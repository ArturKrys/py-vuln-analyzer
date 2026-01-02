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
        # Each Item is: ( (Source_Name, Source_Line), (Sanitizer_1, Sanitizer_2, ...) )
        self.taints: Set[Tuple[Tuple[str, int], Tuple[Tuple[str, int], ...]]] = set()

    def add_source_to_label(self, name: str, line: int):
        self.taints.add(((name, line), ()))

    def add_sanitizer(self, name: str, line: int):
        new_taints = set()
        sanitizer = (name, line)

        for source, chain in self.taints:
            if sanitizer not in chain:
                new_taints.add((source, chain + (sanitizer,)))
            else:
                new_taints.add((source, chain))

        self.taints = new_taints
    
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

    def get_patterns_for_source(self, name: str) -> List[Pattern]:
        return [p for p in self.patterns if name in p.sources]

    def get_patterns_for_sanitizer(self, name: str) -> List[Pattern]:
        return [p for p in self.patterns if name in p.sanitizers]

    def get_patterns_for_sink(self, name: str) -> List[Pattern]:
        return [p for p in self.patterns if name in p.sinks]

class MultiLabelling:
    def __init__(self):
        self.map: Dict[str, MultiLabel] = {}

    def get_multilabel(self, var_name: str) -> MultiLabel:
        return self.map.get(var_name, MultiLabel())

    def set_multilabel(self, var_name: str, multilabel: MultiLabel):
        self.map[var_name] = multilabel

class Vulnerabilities:
    def __init__(self):
        self.detected: List[Dict[str, Any]] = []
        self.last_num: Dict[str, int] = {}

    def report(self, pattern: Pattern, source: Tuple[str, int], sink: Tuple[str, int], sanitizers: List[Tuple[str, int]]):
        new_flow = ["explicit", [list(s) for s in sanitizers]]

        # Check if this vulnerability already exists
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
            
            # Check and Initialize if it's the first time we see this Pattern
            if pattern.name not in self.last_num:
                self.last_num[pattern.name] = 1
            
            entry = {
                "vulnerability": f"{pattern.name}_{self.last_num[pattern.name]}",
                "source": list(source),
                "sink": list(sink),
                "flows": [new_flow]
            }
            self.detected.append(entry)
            
            # Increment for the next one
            self.last_num[pattern.name] += 1


# =============================================================================
# 2. LOGIC & TRAVERSAL
# =============================================================================

class VulnerabilityLabeler:
    def __init__(self, vuln_data: List[Dict[str, Any]], debug: bool = False):
        self.policy = Policy(vuln_data)
        self.vulnerabilities = Vulnerabilities()
        self.debug = debug
        self.labelling = MultiLabelling()
        self.partially_defined: Set[str] = set()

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
        return pc.combine(MultiLabel())
    
    def visit_Name(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        var_name = node.get('id')
        ctx = node.get('ctx', {}).get('ast_type')
        lineno = node.get('lineno', 0)

        if ctx == 'Load':
            existing_ml = self.labelling.get_multilabel(var_name)
            result_ml = existing_ml.combine(pc)

            # Sanitizers
            sanitizer_patterns = self.policy.get_patterns_for_sanitizer(var_name)
            for p in sanitizer_patterns:
                result_ml.add_sanitizer(p.name, var_name, lineno)

            # Explicit Sources
            source_patterns = self.policy.get_patterns_for_source(var_name)
            for p in source_patterns:
                result_ml.add_source(p.name, var_name, lineno)

            # Uninitialized Sources
            is_unknown = var_name not in self.labelling.map
            is_partial = var_name in self.partially_defined

            if is_unknown or is_partial:
                self.log(f"Variable '{var_name}' treated as source at line {lineno}")
                for p in self.policy.patterns:
                    result_ml.add_source(p.name, var_name, lineno)

            return result_ml
        
        if ctx == 'Store' and var_name in self.partially_defined:
            self.partially_defined.remove(var_name)
            
        return pc

    def visit_BinOp(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        left = self.visit(node.get('left'), pc)
        right = self.visit(node.get('right'), pc)
        return left.combine(right)

    def visit_UnaryOp(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        return self.visit(node.get('operand'), pc)

    def visit_BoolOp(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        combined_ml = MultiLabel()
        for value in node.get('values', []):
            val_ml = self.visit(value, pc)
            combined_ml = combined_ml.combine(val_ml)
        return combined_ml

    def visit_Compare(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        # Taint flows from the left side and all comparators.
        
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

        self.log(f"Analyzing call to '{func_name}'")

        args_ml = MultiLabel()
        for arg in node.get('args', []):
            arg_ml = self.visit(arg, pc)
            args_ml = args_ml.combine(arg_ml)

        if func_node['ast_type'] == 'Attribute':
            obj_taint = self.visit(func_node.get('value'), pc)
            args_ml = args_ml.combine(obj_taint)

        # Check Sinks
        sink_patterns = self.policy.get_patterns_for_sink(func_name)
        for p in sink_patterns:
            if args_ml.check_if_exists_by_pattern(p.name):
                label = args_ml.labels.get(p.name)
                for src, san_chain in label.taints:
                    self.log(f"!! Vulnerability found: Call Sink '{func_name}' with Source {src}")
                    self.vulnerabilities.report(
                        p, src, (func_name, lineno), list(san_chain))

        # Handle Return Value
        result_ml = args_ml.combine(MultiLabel()) 

        # Source Function
        source_patterns = self.policy.get_patterns_for_source(func_name)
        for p in source_patterns:
            result_ml.add_source(p.name, func_name, lineno)

        # Sanitizer Function
        sanitizer_patterns = self.policy.get_patterns_for_sanitizer(func_name)
        for p in sanitizer_patterns:
            result_ml.add_sanitizer(p.name, func_name, lineno)
            
        return result_ml

    def visit_Attribute(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        obj_taint = self.visit(node.get('value'), pc)
        return obj_taint

    def visit_Subscript(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        obj_taint = self.visit(node.get('value'), pc)
        slice_taint = self.visit(node.get('slice'), pc)
        return obj_taint.combine(slice_taint)

    # --------------------------------------------------------------------------
    # STATEMENTS
    # --------------------------------------------------------------------------

    def visit_Assign(self, node: Dict[str, Any], pc: MultiLabel):
        lineno = node.get('lineno', 0)
        
        # Evaluate Right Hand Side
        rhs_ml = self.visit(node.get('value'), pc)
        
        # Check and Update Left Hand Side
        for target in node.get('targets', []):                
            if target['ast_type'] == 'Name':
                var_name = target['id']
                
                if var_name in self.partially_defined:
                    self.partially_defined.remove(var_name)

                # Check Sink
                sink_patterns = self.policy.get_patterns_for_sink(var_name)
                self.check_sinks(sink_patterns, rhs_ml, var_name, lineno)

                # Update Memory
                self.labelling.set_multilabel(var_name, rhs_ml)
                self.log(f"Assigned taint to '{var_name}': {rhs_ml}")

            elif target['ast_type'] == 'Attribute':
                obj_node = target.get('value')
                attr_name = target.get('attr')
                
                if obj_node['ast_type'] == 'Name':
                    obj_name = obj_node['id']

                    # Handle Partial Definition
                    existing_ml = self.get_existing_ml(obj_name, obj_node, pc)
                    new_ml = existing_ml.combine(rhs_ml)

                    # Check Sinks
                    sink_patterns = self.policy.get_patterns_for_sink(obj_name)
                    sink_patterns_attr = self.policy.get_patterns_for_sink(attr_name)

                    self.check_sinks(sink_patterns, new_ml, obj_name, lineno)
                    self.check_sinks(sink_patterns_attr, rhs_ml, attr_name, lineno)

                    # Update Memory
                    self.labelling.set_multilabel(obj_name, new_ml)
                    self.log(f"Assigned taint to object '{obj_name}' via attribute '{attr_name}': {rhs_ml}")

            elif target['ast_type'] == 'Subscript':
                obj_node = target.get('value')
                slice_node = target.get('slice')
                
                # The container gets tainted if RHS or Index is dirty
                idx_taint = self.visit(slice_node, pc)
                assign_taint = rhs_ml.combine(idx_taint)

                if obj_node['ast_type'] == 'Name':
                    obj_name = obj_node['id']

                    # Handle Partial Definition
                    existing_ml = self.get_existing_ml(obj_name, obj_node, pc)
                    new_ml = existing_ml.combine(assign_taint)

                    # Check sinks
                    sink_patterns = self.policy.get_patterns_for_sink(obj_name)
                    self.check_sinks(sink_patterns, new_ml, obj_name, lineno)

                    # Update Memory
                    self.labelling.set_multilabel(obj_name, new_ml)
                    self.log(f"Assigned taint to container '{obj_name}': {assign_taint}")
        
        return MultiLabel()

    def visit_Expr(self, node: Dict[str, Any], pc: MultiLabel):
        new_ml = self.visit(node.get('value'), pc)
        return new_ml
    
    def visit_If(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        # Analyze the condition
        self.visit(node.get('test'), pc)
        
        # Snapshot state before branching
        start_map = self.labelling.map.copy()
        start_partial = self.partially_defined.copy()
        
        # Then body
        self.visit(node.get('body'), pc)
        body_map = self.labelling.map.copy()
        body_partial = self.partially_defined.copy()
        
        # Else body (Restore memory to initial state)
        self.labelling.map = start_map.copy()
        self.partially_defined = start_partial.copy()
        
        self.visit(node.get('orelse'), pc)
        else_map = self.labelling.map.copy()
        else_partial = self.partially_defined.copy()
        
        # Merge Paths
        all_vars = set(body_map.keys()) | set(else_map.keys())
        final_map = {}
        final_partial = body_partial.union(else_partial)
        
        for var in all_vars:
            ml_body = body_map.get(var)
            ml_else = else_map.get(var)
            
            if ml_body and ml_else:
                # If it exists in both, combine taints
                final_map[var] = ml_body.combine(ml_else)
            elif ml_body:
                # If it exists in the If body only, it's partially defined
                final_map[var] = ml_body
                final_partial.add(var)
            elif ml_else:
                # If it exists in the Else body only, it's partially defined
                final_map[var] = ml_else
                final_partial.add(var)
        
        self.labelling.map = final_map
        self.partially_defined = final_partial
        
        return MultiLabel()

    def visit_While(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        self.visit(node.get('test'), pc)
    
        start_map = self.labelling.map.copy()
        start_partial = self.partially_defined.copy()    
        current_map = start_map.copy()
        current_partial = start_partial.copy()
        
        # Safety limit to prevent infinite loops
        max_iterations = 20 
        
        for _ in range(max_iterations):
            # Snapshot state before running body
            prev_state_repr = str(current_map)
            
            self.labelling.map = current_map.copy()
            self.partially_defined = current_partial.copy()
            
            self.visit(node.get('body'), pc)
            
            # Capture state after running body
            body_map = self.labelling.map.copy()
            body_partial = self.partially_defined.copy()
            
            # Current = Previous + Body
            all_vars = set(current_map.keys()) | set(body_map.keys())
            new_map = {}
            new_partial = current_partial.union(body_partial)
            
            for var in all_vars:
                ml_curr = current_map.get(var)
                ml_body = body_map.get(var)
                
                if ml_curr and ml_body:
                    new_map[var] = ml_curr.combine(ml_body)
                elif ml_curr:
                    new_map[var] = ml_curr
                elif ml_body:
                    new_map[var] = ml_body
                    new_partial.add(var)
            
            current_map = new_map
            current_partial = new_partial
            
            # Check for Fixed Point (Convergence)
            if str(current_map) == prev_state_repr:
                self.log(f"Loop converged after {_ + 1} iterations.")
                break

        # Apply Final State
        self.labelling.map = current_map
        self.partially_defined = current_partial
        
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
                for src, san_chain in label.taints:
                    self.vulnerabilities.report(p, src, (var_name, lineno), list(san_chain))
    
    def get_existing_ml(self, var_name: str, node: Dict[str, Any], pc: MultiLabel):
        if var_name not in self.labelling.map and var_name not in ['self']:
            self.partially_defined.add(var_name)
            self.log(f"Marked object '{var_name}' as Partially Defined via Subscript")
            existing_ml = MultiLabel()
        else:
            existing_ml = self.visit(node, pc)

        return existing_ml