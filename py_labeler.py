from __future__ import annotations
import json
import sys
from typing import List, Dict, Any, Set, Tuple

# =============================================================================
# 1. CORE DATA STRUCTURES
# =============================================================================

class Pattern:
    def __init__(self, name: str, sources: List[str], sanitizers: List[str], sinks: List[str], implicit: bool = False):
        self.name = name
        self.sources = set(sources)
        self.sanitizers = set(sanitizers)
        self.sinks = set(sinks)
        self.implicit = implicit

class Label:
    def __init__(self):
        # 3-item tuple: (Source, Sanitizers, Is_Implicit)
        self.taints: Set[Tuple[Tuple[str, int], Tuple[Tuple[str, int], ...], bool]] = set()

    def add_source_to_label(self, name: str, line: int):
        self.taints.add(((name, line), (), False))

    def add_sanitizer(self, name: str, line: int):
        new_taints = set()
        sanitizer = (name, line)

        for source, chain, implicit in self.taints:
            if sanitizer not in chain:
                new_taints.add((source, chain + (sanitizer,), implicit))
            else:
                new_taints.add((source, chain, implicit))

        self.taints = new_taints
    
    def make_implicit(self) -> Label:
        new_label = Label()
        for src, chain, _ in self.taints:
            new_label.taints.add((src, chain, True))
        return new_label
    
    def copy(self) -> Label:
        new_label = Label()
        new_label.taints = self.taints.copy()
        return new_label

    def combine(self, other: Label) -> Label:
        new_label = self.copy()
        new_label.taints.update(other.taints)
        return new_label
    
    @property
    def sources(self):
        return {t[0] for t in self.taints}
    
    @property
    def sanitizers(self):
        return {t[1] for t in self.taints}

    def __repr__(self):
        return f"Label({list(self.taints)})"

class MultiLabel:
    def __init__(self):
        self.labels: Dict[str, Label] = {}

    def get_label(self, pattern_name: str) -> Label:
        if pattern_name not in self.labels:
            self.labels[pattern_name] = Label()
        return self.labels[pattern_name]

    def add_source(self, pattern_name: str, source_name: str, line: int):
        self.get_label(pattern_name).add_source_to_label(source_name, line)

    def add_sanitizer(self, pattern_name: str, sanitizer_name: str, line: int):
        if pattern_name in self.labels:
            self.labels[pattern_name].add_sanitizer(sanitizer_name, line)

    def check_if_exists_by_pattern(self, pattern_name: str) -> bool:
        return pattern_name in self.labels

    def combine(self, other: MultiLabel) -> MultiLabel:
        new_ml = MultiLabel()
        all_patterns = set(self.labels.keys()) | set(other.labels.keys())
        for p in all_patterns:
            l1 = self.labels.get(p)
            l2 = other.labels.get(p)
            if l1 and l2:
                new_ml.labels[p] = l1.combine(l2)
            elif l1:
                new_ml.labels[p] = l1.copy()
            elif l2:
                new_ml.labels[p] = l2.copy()
        return new_ml

class Policy:
    def __init__(self, patterns_data: List[Dict]):
        self.patterns: List[Pattern] = []
        for p in patterns_data:
            self.patterns.append(Pattern(
                p['vulnerability'], 
                p['sources'], 
                p['sanitizers'], 
                p['sinks'],
                p.get('implicit') == 'yes'
            ))
        self.pattern_map = {p.name: p for p in self.patterns}

    def get_implicit_taints(self, pc: MultiLabel) -> MultiLabel:
        implicit_ml = MultiLabel()
        for pattern_name, label in pc.labels.items():
            pattern_def = self.pattern_map.get(pattern_name)
            
            if pattern_def and pattern_def.implicit:
                implicit_ml.labels[pattern_name] = label.make_implicit()
                
        return implicit_ml

    def get_patterns_for_source(self, name: str) -> List[Pattern]:
        return [p for p in self.patterns if name in p.sources]

    def get_patterns_for_sanitizer(self, name: str) -> List[Pattern]:
        return [p for p in self.patterns if name in p.sanitizers]

    def get_patterns_for_sink(self, name: str) -> List[Pattern]:
        return [p for p in self.patterns if name in p.sinks]

class AnalysisState:
    def __init__(self, existing_map=None, existing_partials=None):
        self.map: Dict[str, MultiLabel] = existing_map.copy() if existing_map else {}
        self.partially_defined: Set[str] = existing_partials.copy() if existing_partials else set()

    def copy(self) -> AnalysisState:
        return AnalysisState(self.map, self.partially_defined)

    def get_multilabel(self, var_name: str) -> MultiLabel:
        ml = self.map.get(var_name, MultiLabel())
        return ml.combine(MultiLabel()) 

    def set_multilabel(self, var_name: str, ml: MultiLabel, keep_partial: bool = False):
        self.map[var_name] = ml
        if not keep_partial:
            if var_name in self.partially_defined:
                self.partially_defined.remove(var_name)
        else:
            self.partially_defined.add(var_name)

    def merge(self, other: AnalysisState) -> AnalysisState:
        new_state = AnalysisState()
        new_state.partially_defined = self.partially_defined.union(other.partially_defined)
        
        all_vars = set(self.map.keys()) | set(other.map.keys())
        for var in all_vars:
            ml_self = self.map.get(var)
            ml_other = other.map.get(var)
            
            if ml_self and ml_other:
                new_state.map[var] = ml_self.combine(ml_other)
            elif ml_self:
                new_state.map[var] = ml_self
                new_state.partially_defined.add(var)
            elif ml_other:
                new_state.map[var] = ml_other
                new_state.partially_defined.add(var)
        return new_state

class Vulnerabilities:
    def __init__(self):
        self.detected: List[Dict[str, Any]] = []
        self.last_num: Dict[str, int] = {}

    def report(self, pattern: Pattern, source: Tuple[str, int], sink: Tuple[str, int], sanitizers: List[Tuple[str, int]], implicit: bool = False):
        flow_type = "implicit" if implicit else "explicit"
        new_flow = [flow_type, [list(s) for s in sanitizers]]

        found_entry = None
        for entry in self.detected:
            if (entry['vulnerability'].startswith(pattern.name + "_") and 
                entry['source'] == list(source) and 
                entry['sink'] == list(sink)):
                found_entry = entry
                break
        
        if found_entry:
            if new_flow not in found_entry['flows']:
                found_entry['flows'].append(new_flow)
        else:
            if pattern.name not in self.last_num:
                self.last_num[pattern.name] = 1
            
            entry = {
                "vulnerability": f"{pattern.name}_{self.last_num[pattern.name]}",
                "source": list(source),
                "sink": list(sink),
                "flows": [new_flow]
            }
            self.detected.append(entry)
            self.last_num[pattern.name] += 1

# =============================================================================
# 2. LOGIC & TRAVERSAL
# =============================================================================

class VulnerabilityLabeler:
    def __init__(self, vuln_data: List[Dict[str, Any]], debug: bool = False):
        self.policy = Policy(vuln_data)
        self.vulnerabilities = Vulnerabilities()
        self.debug = debug
        self.state = AnalysisState()

    def log(self, message: str):
        if self.debug:
            print(f"[DEBUG] {message}", file=sys.stderr)

    def analyze(self, ast_root: Dict[str, Any]):
        initial_pc = MultiLabel()
        ast_root = ast_root.get('body')
        self.visit(ast_root, initial_pc)

    def visit(self, node: Any, pc: MultiLabel) -> MultiLabel:
        if isinstance(node, list):
            for item in node:
                self.visit(item, pc)
            return MultiLabel()

        if not isinstance(node, dict) or 'ast_type' not in node:
            return MultiLabel()

        node_type = node['ast_type']
      
        match node_type:
            # --- Expressions ---
            case "Constant":
                return self.visit_Constant(node, pc)
            case "Name":
                return self.visit_Name(node, pc)
            case "BinOp":
                return self.visit_BinOp(node, pc)
            case "UnaryOp":
                return self.visit_UnaryOp(node, pc)
            case "BoolOp":
                return self.visit_BoolOp(node, pc)
            case "Compare":
                return self.visit_Compare(node, pc)
            case "Call":
                return self.visit_Call(node, pc)
            case "Attribute":
                return self.visit_Attribute(node, pc)
            case "Subscript":
                return self.visit_Subscript(node, pc)

            # --- Statements ---
            case "Expr":
                return self.visit_Expr(node, pc)
            case "Assign":
                return self.visit_Assign(node, pc)
            case "If":
                return self.visit_If(node, pc)
            case "While":
                return self.visit_While(node, pc)

            # --- Default ---
            case _:
                print("Error: Unknown node type")

    # --------------------------------------------------------------------------
    # EXPRESSIONS
    # --------------------------------------------------------------------------

    def visit_Constant(self, node: Dict[str, Any], pc: MultiLabel)  -> MultiLabel:
        self.log(f"[VISITING CONSTANT: {node.get('value')}] [line {node.get('lineno', 0)}]")
        return MultiLabel()
    
    def visit_Name(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        var_name = node.get('id')
        ctx = node.get('ctx', {}).get('ast_type')
        lineno = node.get('lineno', 0)
        
        self.log(f"[VISITING NAME: {var_name}] [line {lineno}]")

        if ctx == 'Load':
            result_ml = self.state.get_multilabel(var_name)

            for p in self.policy.get_patterns_for_sanitizer(var_name):
                result_ml.add_sanitizer(p.name, var_name, lineno)

            for p in self.policy.get_patterns_for_source(var_name):
                result_ml.add_source(p.name, var_name, lineno)

            is_unknown = var_name not in self.state.map
            is_partial = var_name in self.state.partially_defined

            if is_unknown:
                self.log(f"Variable '{var_name}' treated as source (Unknown)")
                for p in self.policy.patterns:
                    result_ml.add_source(p.name, var_name, lineno)
            if is_partial:
                self.log(f"Variable '{var_name}' treated as source (Partial)")
                for p in self.policy.patterns:
                    result_ml.add_source(p.name, var_name, lineno)
            

            return result_ml
        
        return pc

    def visit_BinOp(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        self.log(f"[VISITING BINARY OPERATION] [line {node.get('lineno', 0)}]")
        
        left = self.visit(node.get('left'), pc)
        right = self.visit(node.get('right'), pc)
        return left.combine(right)

    def visit_UnaryOp(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        self.log(f"[VISITING UNARY OPERATION] [line {node.get('lineno', 0)}]")
        return self.visit(node.get('operand'), pc)

    def visit_BoolOp(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        self.log(f"[VISITING BOOLEAN OPERATION] [line {node.get('lineno', 0)}]")
        
        combined_ml = MultiLabel()
        for value in node.get('values', []):
            val_ml = self.visit(value, pc)
            combined_ml = combined_ml.combine(val_ml)
        return combined_ml

    def visit_Compare(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        self.log(f"[VISITING COMPARE] [line {node.get('lineno', 0)}]")
        
        # Visit Left Operand
        combined_ml = self.visit(node.get('left'), pc)
        # Visit all Comparators
        for comparator in node.get('comparators', []):
            comp_ml = self.visit(comparator, pc)
            combined_ml = combined_ml.combine(comp_ml)
            
        return combined_ml

    def visit_Call(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        func_node = node.get('func')
        func_name = self._get_name(func_node)
        lineno = func_node.get('lineno', 0)

        self.log(f"[VISITING CALL: {func_name}] [line {node.get('lineno', 0)}]")

        # Calculate Argument Taint
        args_ml = MultiLabel()
        for arg in node.get('args', []):
            arg_ml = self.visit(arg, pc)
            args_ml = args_ml.combine(arg_ml)

        if func_node['ast_type'] == 'Attribute':
            obj_taint = self.visit(func_node.get('value'), pc)
            args_ml = args_ml.combine(obj_taint)

        # Check Sinks (Arguments and Implicit Context)
        sink_patterns = self.policy.get_patterns_for_sink(func_name)
        implicit_taint = self.policy.get_implicit_taints(pc)
        sink_check_taint = args_ml.combine(implicit_taint)
        
        self.check_sinks(sink_patterns, sink_check_taint, func_name, lineno)
        result_ml = args_ml.combine(implicit_taint) 

        source_patterns = self.policy.get_patterns_for_source(func_name)
        for p in source_patterns:
            result_ml.add_source(p.name, func_name, lineno)

        sanitizer_patterns = self.policy.get_patterns_for_sanitizer(func_name)
        for p in sanitizer_patterns:
            result_ml.add_sanitizer(p.name, func_name, lineno)
            
        return result_ml

    def visit_Attribute(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        self.log(f"[VISITING ATTRIBUTE] [line {node.get('lineno', 0)}]")
        obj_taint = self.visit(node.get('value'), pc)
        return obj_taint

    def visit_Subscript(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        self.log(f"[VISITING SUBSCRIPT] [line {node.get('lineno', 0)}]")
        obj_taint = self.visit(node.get('value'), pc)
        slice_taint = self.visit(node.get('slice'), pc)
        return obj_taint.combine(slice_taint)

    # --------------------------------------------------------------------------
    # STATEMENTS
    # --------------------------------------------------------------------------

    def visit_Assign(self, node: Dict[str, Any], pc: MultiLabel):
        lineno = node.get('lineno', 0)
        
        # Evaluate RHS and Implicit Context
        rhs_ml = self.visit(node.get('value'), pc)
        implicit_taint = self.policy.get_implicit_taints(pc)
        combined_ml = rhs_ml.combine(implicit_taint)
        
        for target in node.get('targets', []):                
            # Standard Assignment
            if target['ast_type'] == 'Name':
                var_name = target['id']

                self.log(f"[VISITING STANDARD ASSIGN: {var_name}] [{lineno}]")

                self.check_sinks(self.policy.get_patterns_for_sink(var_name), combined_ml, var_name, lineno)
                self.state.set_multilabel(var_name, combined_ml, keep_partial=False)

            elif target['ast_type'] == 'Attribute':
                obj_node = target.get('value')
                attr_name = target.get('attr')
                
                if obj_node['ast_type'] == 'Name':
                    obj_name = obj_node['id']
                    self.log(f"[VISITING ATTRIBUTE ASSIGN: {obj_name}.{attr_name}] [{lineno}]")

                    is_implicit_creation = (obj_name not in self.state.map) or (obj_name in self.state.partially_defined)
                    existing_ml = self.get_existing_ml(obj_name, obj_node, pc)
                    new_ml = existing_ml.combine(combined_ml)

                    # Check Sinks for object and attribute
                    self.check_sinks(self.policy.get_patterns_for_sink(obj_name), new_ml, obj_name, lineno)
                    self.check_sinks(self.policy.get_patterns_for_sink(attr_name), combined_ml, attr_name, lineno)

                    self.state.set_multilabel(obj_name, new_ml, keep_partial=is_implicit_creation)

            elif target['ast_type'] == 'Subscript':
                obj_node = target.get('value')
                slice_node = target.get('slice')
                
                idx_taint = self.visit(slice_node, pc)
                assign_taint = combined_ml.combine(idx_taint)

                if obj_node['ast_type'] == 'Name':
                    obj_name = obj_node['id']
                    self.log(f"[VISITING SUBSCRIPT ASSIGN: {obj_name}[{slice_node}] [{lineno}]")

                    is_implicit_creation = (obj_name not in self.state.map) or (obj_name in self.state.partially_defined)
                    existing_ml = self.get_existing_ml(obj_name, obj_node, pc)
                    
                    # Merge index taint into the object
                    new_ml = existing_ml.combine(assign_taint)
                    self.check_sinks(self.policy.get_patterns_for_sink(obj_name), new_ml, obj_name, lineno)
                    self.state.set_multilabel(obj_name, new_ml, keep_partial=is_implicit_creation)
        
        return MultiLabel()

    def visit_Expr(self, node: Dict[str, Any], pc: MultiLabel):
        self.log(f"[VISITING EXPRESSION] [line {node.get('lineno', 0)}]")
        new_ml = self.visit(node.get('value'), pc)
        return new_ml
    
    def visit_If(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        self.log(f"[VISITING IF] [line {node.get('lineno', 0)}]")
        
        cond_taint = self.visit(node.get('test'), pc)
        new_pc = pc.combine(cond_taint)
        
        initial_state = self.state.copy()
        
        self.visit(node.get('body'), new_pc)
        body_state = self.state
        
        self.state = initial_state.copy()
        self.visit(node.get('orelse'), new_pc)
        else_state = self.state
        
        self.state = body_state.merge(else_state)
        
        return MultiLabel()

    def visit_While(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        accumulated_state = self.state.copy()
        
        self.log(f"[VISITING WHILE] [line {node.get('lineno', 0)}]")

        for _ in range(20):
            prev_state_repr = str(accumulated_state)
            
            # Reset the analyzer state to the accumulated state for the current iteration
            self.state = accumulated_state.copy()
            
            # Reevaluate the condition inside the loop
            cond_taint = self.visit(node.get('test'), pc)
            loop_pc = pc.combine(cond_taint)
            
            # Visit the body using the updated loop_pc
            self.visit(node.get('body'), loop_pc)
            
            # Merge the state resulting from the body into the accumulator
            after_body_state = self.state
            accumulated_state = accumulated_state.merge(after_body_state)
            
            # Check for convergence
            if str(accumulated_state) == prev_state_repr:
                break

        self.state = accumulated_state
        return MultiLabel()

    # --------------------------------------------------------------------------
    # UTILS
    # --------------------------------------------------------------------------

    def _get_name(self, node):
        if node['ast_type'] == 'Name':
            return node['id']
        if node['ast_type'] == 'Attribute':
            return node['attr']
        return "unknown"
    
    def check_sinks(self, sink_patterns: list, ml: MultiLabel, var_name: str, lineno: int):
        for p in sink_patterns:
            if ml.check_if_exists_by_pattern(p.name):
                label = ml.get_label(p.name)
                for src, san_chain, is_implicit in label.taints:
                    self.vulnerabilities.report(p, src, (var_name, lineno), list(san_chain), is_implicit)
    
    def get_existing_ml(self, var: str, node: dict, pc: MultiLabel) -> MultiLabel:
        if var not in self.state.map and var != 'self':
            res = MultiLabel()
            for p in self.policy.get_patterns_for_source(var):
                res.get_label(p.name).add_source_to_label(var, node.get('lineno', 0))
            self.state.partially_defined.add(var)
            return res
        return self.visit(node, pc)