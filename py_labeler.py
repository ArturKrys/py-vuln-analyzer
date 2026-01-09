from __future__ import annotations
import sys
from typing import List, Dict, Any, Set, Tuple

# =============================================================================
# 1. CORE DATA STRUCTURES
# =============================================================================

"""
    Class Pattern represents each vulnerability pattern given to the program using a JSON.
"""
class Pattern:
    def __init__(self, name: str, sources: List[str], sanitizers: List[str], sinks: List[str], implicit: bool = False):
        self._name = name
        self._sources = set(sources)
        self._sanitizers = set(sanitizers)
        self._sinks = set(sinks)
        self._implicit = implicit
    
    @property
    def name(self) -> str:
        return self._name

    @property
    def implicit(self) -> bool:
        return self._implicit

    # Returns True if the given name is a source for this pattern
    def is_source(self, name: str) -> bool:
        return name in self._sources

    # Returns True if the given name is a sanitizer for this pattern
    def is_sanitizer(self, name: str) -> bool:
        return name in self._sanitizers

    # Returns True if the given name is a sink for this pattern
    def is_sink(self, name: str) -> bool:
        return name in self._sinks

"""
    Class Label represents the integrity of identified flows. It mainly of a 3-item tuple set
        where each flow is represented with (source, [sanitizers], is_implicit).
    Helper functions allow adding sources, appending sanitizers to existing flows, and merging labels from different execution paths
"""
class Label:
    def __init__(self):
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

    def merge(self, other: Label) -> Label:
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

"""
    Class MultiLabel allows multiple vulnerabilities to be tracked simultaneously. It's a dictionary
        which maps a pattern name to the Label associated with that pattern.
    Helper functions allow adding sources or sanitizers to specific patterns and merging MultiLabels
        from different execution branches, for example merging the results of `if` and `else` blocks.
"""
class MultiLabel:
    def __init__(self):
        self.labels: Dict[str, Label] = {}
        self.fields: Dict[str, MultiLabel] = {}

    def get_label(self, pattern_name: str) -> Label:
        if pattern_name not in self.labels:
            self.labels[pattern_name] = Label()
        return self.labels[pattern_name]

    def add_source(self, pattern_name: str, source_name: str, line: int):
        self.get_label(pattern_name).add_source_to_label(source_name, line)

    def add_sanitizer(self, pattern_name: str, sanitizer_name: str, line: int):
        if pattern_name in self.labels:
            self.labels[pattern_name].add_sanitizer(sanitizer_name, line)
        for field_ml in self.fields.values():
            field_ml.add_sanitizer(pattern_name, sanitizer_name, line)

    def check_if_exists_by_pattern(self, pattern_name: str) -> bool:
        return pattern_name in self.labels

    def merge(self, other: MultiLabel) -> MultiLabel:
        new_ml = MultiLabel()
        all_patterns = set(self.labels.keys()) | set(other.labels.keys())
        for p in all_patterns:
            l1 = self.labels.get(p)
            l2 = other.labels.get(p)
            if l1 and l2:
                new_ml.labels[p] = l1.merge(l2)
            elif l1:
                new_ml.labels[p] = l1.copy()
            elif l2:
                new_ml.labels[p] = l2.copy()

        all_fields = set(self.fields.keys()) | set(other.fields.keys())
        for f in all_fields:
            f1 = self.fields.get(f, MultiLabel())
            f2 = other.fields.get(f, MultiLabel())
            new_ml.fields[f] = f1.merge(f2)
        
        return new_ml
    
    def flatten_taint(self) -> MultiLabel:
        # Merge all taints from fields into the main labels
        new_ml = self.merge(MultiLabel()) # Copy self
        
        for field_ml in self.fields.values():
            flat_field = field_ml.flatten_taint()
            new_ml = new_ml.merge(flat_field)
            
        return new_ml

"""
    Class Policy represents the whole set of vulnerability patterns which come in the patterns JSON.
    Some getter functions were implemented for easier access.

    get_implicit_taints: Iterates through the given path condition and for every vulnerability 
        pattern that supports implicit tracking, converts all associated flows into implicit flows.
"""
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
        return [p for p in self.patterns if p.is_source(name)]

    def get_patterns_for_sanitizer(self, name: str) -> List[Pattern]:
        return [p for p in self.patterns if p.is_sanitizer(name)]

    def get_patterns_for_sink(self, name: str) -> List[Pattern]:
        return [p for p in self.patterns if p.is_sink(name)]

"""
    Class Vulnerabilities is used to store every vulnerability detected during the analysis and report it.
    The report() function records a new flow and if a vulnerability with the same pattern, source, and sink already 
        exists, the flow is appended to that entry's list. Otherwise, a new entry is created.
"""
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

"""
    Class MultiLabelling represents the symbolic memory of the program. It maps variable names to their current
        taint status (MultiLabel) and tracks variables that are only partially defined.
"""
class MultiLabelling:
    def __init__(self, existing_map=None, existing_partials=None):
        self.map: Dict[str, MultiLabel] = existing_map.copy() if existing_map else {}
        self.partially_defined: Set[str] = existing_partials.copy() if existing_partials else set()

    def copy(self) -> MultiLabelling:
        return MultiLabelling(self.map, self.partially_defined)

    def get_multilabel(self, var_name: str) -> MultiLabel:
        ml = self.map.get(var_name, MultiLabel())
        return ml.merge(MultiLabel()) 

    def set_multilabel(self, var_name: str, ml: MultiLabel, keep_partial: bool = False):
        self.map[var_name] = ml
        if not keep_partial:
            if var_name in self.partially_defined:
                self.partially_defined.remove(var_name)
        else:
            self.partially_defined.add(var_name)

    def merge(self, other: MultiLabelling) -> MultiLabelling:
        new_state = MultiLabelling()
        
        # Union of explicit partials
        new_state.partially_defined = self.partially_defined.union(other.partially_defined)
        
        all_vars = set(self.map.keys()) | set(other.map.keys())
        for var in all_vars:
            ml_self = self.map.get(var)
            ml_other = other.map.get(var)
            
            if ml_self and ml_other:
                new_state.map[var] = ml_self.merge(ml_other)
            elif ml_self:
                new_state.map[var] = ml_self
                new_state.partially_defined.add(var) # Var missing in 'other' -> Partial
            elif ml_other:
                new_state.map[var] = ml_other
                new_state.partially_defined.add(var) # Var missing in 'self' -> Partial
        return new_state
    
    def __repr__(self):
        sorted_map = sorted((k, str(v)) for k, v in self.map.items())
        sorted_partials = sorted(list(self.partially_defined))
        return f"Map: {sorted_map}, Partials: {sorted_partials}"

# =============================================================================
# 2. LOGIC
# =============================================================================

"""
    Class VulnerabilityLabeler is the execution engine of the static taint analysis. It implements a Visitor pattern
        to traverse the AST of the target program. A List of MultiLabelling objects is used to track different scopes.
        Each MultiLabelling object tracks the global state of the scope being analyzed and path conditions are used
        to detect implicit flows.

    analyze: The entry point that begins the recursive traversal of the AST root.
    visit: A recursive function that calls an AST node's handler function.
    check_sinks: A utility function that compares the taints in a MultiLabel against the sinks defined in the 
        policy to identify and report vulnerabilities.
"""
class VulnerabilityLabeler:
    def __init__(self, vuln_data: List[Dict[str, Any]], debug: bool = False):
        self.policy = Policy(vuln_data)
        self.vulnerabilities = Vulnerabilities()
        self.debug = debug
        self.scope_stack: List[MultiLabelling] = [MultiLabelling()]

    @property
    def state(self) -> MultiLabelling:
        return self.scope_stack[-1]
    
    @state.setter
    def state(self, value: MultiLabelling):
        self.scope_stack[-1] = value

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
            case "Tuple":
                return self.visit_Tuple(node, pc)
            case "List":
                return self.visit_List(node, pc)
            case "Dict":
                return self.visit_Dict(node, pc)

            # --- Statements ---
            case "Expr":
                return self.visit_Expr(node, pc)
            case "Assign":
                return self.visit_Assign(node, pc)
            case "If":
                return self.visit_If(node, pc)
            case "While":
                return self.visit_While(node, pc)
            case "FunctionDef":
                return self.visit_FunctionDef(node,pc)

            # --- Default ---
            case _:
                print("Error: Unknown node type")

    # --------------------------------------------------------------------------
    # EXPRESSIONS
    # --------------------------------------------------------------------------

    def visit_Constant(self, node: Dict[str, Any], pc: MultiLabel)  -> MultiLabel:
        self.log(f"[VISITING CONSTANT] '{node.get('value')}' [line {node.get('lineno', 0)}]")
        return MultiLabel()
    
    def visit_Name(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        var_name = node.get('id')
        ctx = node.get('ctx', {}).get('ast_type')
        lineno = node.get('lineno', 0)
        
        self.log(f"[VISITING NAME] '{var_name}' [line {lineno}]")

        if ctx == 'Load':
            result_ml = MultiLabel()
            found_in_memory = False

            # Iterate from the most local to the global scope to search for the var_name
            for scope in reversed(self.scope_stack):
                if var_name in scope.map:
                    result_ml = result_ml.merge(scope.get_multilabel(var_name))
                    found_in_memory = True
                    
                    # Check if it's partial in this specific scope
                    if var_name in scope.partially_defined:
                        self.log(f"[PARTIAL HIT] '{var_name}' is partially defined in this scope")
                        for p in self.policy.patterns:
                                result_ml.add_source(p.name, var_name, lineno)
                    break

            for p in self.policy.get_patterns_for_sanitizer(var_name):
                self.log(f"[SANITIZER ADDED] '{var_name}', pattern '{p.name}' [line {lineno}]")
                result_ml.add_sanitizer(p.name, var_name, lineno)

            for p in self.policy.get_patterns_for_source(var_name):
                self.log(f"[SOURCE ADDED] '{var_name}', pattern '{p.name}' [line {lineno}]")
                result_ml.add_source(p.name, var_name, lineno)

            # If var_name is unknown, it's treated as a universal source
            if not found_in_memory:
                self.log(f"Variable '{var_name}' treated as source (Unknown)")
                for p in self.policy.patterns:
                    result_ml.add_source(p.name, var_name, lineno)

            return result_ml
        
        return pc

    def visit_BinOp(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        self.log(f"[VISITING BINARY OPERATION] [line {node.get('lineno', 0)}]")
        
        left = self.visit(node.get('left'), pc)
        right = self.visit(node.get('right'), pc)
        return left.merge(right)

    def visit_UnaryOp(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        self.log(f"[VISITING UNARY OPERATION] [line {node.get('lineno', 0)}]")
        return self.visit(node.get('operand'), pc)

    def visit_BoolOp(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        self.log(f"[VISITING BOOLEAN OPERATION] [line {node.get('lineno', 0)}]")
        
        merged_ml = MultiLabel()
        for value in node.get('values', []):
            val_ml = self.visit(value, pc)
            merged_ml = merged_ml.merge(val_ml)
        return merged_ml

    def visit_Compare(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        self.log(f"[VISITING COMPARE] [line {node.get('lineno', 0)}]")
        # Visit Left Operand
        merged_ml = self.visit(node.get('left'), pc)
        # Visit all Comparators
        for comparator in node.get('comparators', []):
            comp_ml = self.visit(comparator, pc)
            merged_ml = merged_ml.merge(comp_ml)
            
        return merged_ml

    def visit_Call(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        func_node = node.get('func')
        func_name = self._get_name(func_node)
        lineno = func_node.get('lineno', 0)

        self.log(f"[VISITING CALL] '{func_name}' [line {node.get('lineno', 0)}]")

        args_ml = MultiLabel()
        for arg in node.get('args', []):
            args_ml = args_ml.merge(self.visit(arg, pc))
        
        if func_node['ast_type'] == 'Attribute':
            obj_taint = self.visit(func_node.get('value'), pc)
            args_ml = args_ml.merge(obj_taint)

        implicit_taint = self.policy.get_implicit_taints(pc)
        sink_check_taint = args_ml.merge(implicit_taint)
        
        self.check_sinks(self.policy.get_patterns_for_sink(func_name), sink_check_taint, func_name, lineno)
        result_ml = args_ml.merge(implicit_taint) 

        for p in self.policy.get_patterns_for_source(func_name):
            result_ml.add_source(p.name, func_name, lineno)
        for p in self.policy.get_patterns_for_sanitizer(func_name):
            result_ml.add_sanitizer(p.name, func_name, lineno)
            
        return result_ml

    def visit_Attribute(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        obj_taint = self.visit(node.get('value'), pc)
        attr_name = node.get('attr')
        lineno = node.get('lineno', 0)
        
        self.log(f"[VISITING ATTRIBUTE] '{node.get('value').get('id')}.{node.get('attr')}' [line {lineno}]")
        
        # Extract the base taint of the container.
        container_base_taint = MultiLabel()
        for p_name, label in obj_taint.labels.items():
            container_base_taint.labels[p_name] = label.copy()

        # Exact Field Match
        if attr_name in obj_taint.fields:
            field_taint = obj_taint.fields[attr_name]
            # Merge both taints
            return field_taint.merge(container_base_taint)
        
        # Fallback: Inherit container base and assume new source for missing attribute.
        result = container_base_taint
        for p in self.policy.patterns:
            result.add_source(p.name, attr_name, lineno)
            
        return result

    def visit_Subscript(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        self.log(f"[VISITING SUBSCRIPT] [line {node.get('lineno', 0)}]")
        obj_taint = self.visit(node.get('value'), pc)
        slice_taint = self.visit(node.get('slice'), pc)

        idx_val = self._evaluate(node.get('slice'))
        i_val = str(idx_val) if idx_val is not None else None

        result_taint = MultiLabel()
        
        if i_val is not None and i_val in obj_taint.fields:
            self.log(f"[FINE READ] Accessing resolved field '{i_val}'")
            result_taint = obj_taint.fields[i_val]
        else:
            self.log(f"[COARSE READ] Fallback to object taint")
            result_taint = obj_taint

        return result_taint.merge(slice_taint)
    def visit_Tuple(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:        
        self.log(f"[VISITING TUPLE] [line {node.get('lineno', 0)}]")
        merged_ml = MultiLabel()
        
        for i, elt in enumerate(node.get('elts', [])):
            elt_ml = self.visit(elt, pc)
            merged_ml = merged_ml.merge(elt_ml)
            merged_ml.fields[str(i)] = elt_ml
            
        return merged_ml

    def visit_List(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        self.log(f"[VISITING LIST] [line {node.get('lineno', 0)}]")
        merged_ml = MultiLabel()

        for i, elt in enumerate(node.get('elts', [])):
            elt_ml = self.visit(elt, pc)
            merged_ml = merged_ml.merge(elt_ml)
            merged_ml.fields[str(i)] = elt_ml

        return merged_ml
    
    def visit_Dict(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        self.log(f"[VISITING DICT] [line {node.get('lineno', 0)}]")
        merged_ml = MultiLabel()

        # Visit all Keys
        for key in node.get('keys', []):
            if key is not None:
                key_ml = self.visit(key, pc)
                merged_ml = merged_ml.merge(key_ml)

        # Visit all Values
        for value in node.get('values', []):
            val_ml = self.visit(value, pc)
            merged_ml = merged_ml.merge(val_ml)

        return merged_ml

    # --------------------------------------------------------------------------
    # STATEMENTS
    # --------------------------------------------------------------------------

    def visit_Assign(self, node: Dict[str, Any], pc: MultiLabel):
        lineno = node.get('lineno', 0)
        
        # Evaluate RHS and Implicit Context
        rhs_ml = self.visit(node.get('value'), pc)
        implicit_taint = self.policy.get_implicit_taints(pc)
        merged_ml = rhs_ml.merge(implicit_taint)
        
        for target in node.get('targets', []):                
            # Standard Assignment
            if target['ast_type'] == 'Name':
                var_name = target['id']

                self.log(f"[VISITING STANDARD ASSIGN] '{var_name}' [line {lineno}]")

                self.check_sinks(self.policy.get_patterns_for_sink(var_name), merged_ml, var_name, lineno)
                self.state.set_multilabel(var_name, merged_ml, keep_partial=False)

            elif target['ast_type'] == 'Attribute':
                obj_node = target.get('value')
                attr_name = target.get('attr')
                
                if obj_node['ast_type'] == 'Name':
                    obj_name = obj_node['id']
                    self.log(f"[VISITING ATTRIBUTE ASSIGN] '{obj_name}.{attr_name}' [line {lineno}]")

                    is_implicit_creation = (obj_name not in self.state.map) or (obj_name in self.state.partially_defined)
                    existing_ml = self.get_existing_ml(obj_name, obj_node, pc)
                    
                    # This prevents horizontal taint flow (i.e. c.bad polluting c.good)
                    current_field = existing_ml.fields.get(attr_name, MultiLabel())
                    existing_ml.fields[attr_name] = current_field.merge(merged_ml)
                    
                    # Check Sinks
                    self.check_sinks(self.policy.get_patterns_for_sink(obj_name), merged_ml, obj_name, lineno)
                    self.check_sinks(self.policy.get_patterns_for_sink(attr_name), merged_ml, attr_name, lineno)

                    self.state.set_multilabel(obj_name, existing_ml, keep_partial=is_implicit_creation)

            elif target['ast_type'] == 'Subscript':
                obj_node = target.get('value')
                slice_node = target.get('slice')
                
                idx_taint = self.visit(slice_node, pc)
                assign_taint = merged_ml.merge(idx_taint)

                if obj_node['ast_type'] == 'Name':
                    obj_name = obj_node['id']
                    self.log(f"[VISITING SUBSCRIPT ASSIGN] '{obj_name}[{slice_node}]' [line {lineno}]")

                    is_implicit_creation = (obj_name not in self.state.map) or (obj_name in self.state.partially_defined)
                    existing_ml = self.get_existing_ml(obj_name, obj_node, pc)
                    
                    i_val = None
                    if slice_node and slice_node['ast_type'] == 'Constant':
                        i_val = str(slice_node.get('value'))

                    if i_val is not None:
                        current_field = existing_ml.fields.get(i_val, MultiLabel())
                        existing_ml.fields[i_val] = current_field.merge(assign_taint)
                        
                    else:
                        existing_ml = existing_ml.merge(assign_taint)

                    self.check_sinks(self.policy.get_patterns_for_sink(obj_name), existing_ml, obj_name, lineno)
                    self.state.set_multilabel(obj_name, existing_ml, keep_partial=is_implicit_creation)
            
            elif target['ast_type'] in ('Tuple', 'List'):
                    for i, elt in enumerate(target.get('elts', [])):
                        if elt['ast_type'] == 'Name':
                            var_name = elt['id']
                            i_key = str(i)

                            if i_key in rhs_ml.fields:
                                final_ml = rhs_ml.fields[i_key]
                            else:
                                final_ml = merged_ml

                            # Merge Implicit Context
                            final_ml = final_ml.merge(implicit_taint)

                            self.check_sinks(self.policy.get_patterns_for_sink(var_name), final_ml, var_name, lineno)
                            self.state.set_multilabel(var_name, final_ml, keep_partial=False)
        
        return MultiLabel()

    def visit_Expr(self, node: Dict[str, Any], pc: MultiLabel):
        self.log(f"[VISITING EXPRESSION] [line {node.get('lineno', 0)}]")
        new_ml = self.visit(node.get('value'), pc)
        return new_ml
    
    def visit_If(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        self.log(f"[VISITING IF] [line {node.get('lineno', 0)}]")
        
        cond_const = self._evaluate(node.get('test'))
        
        if cond_const is True:
            self.visit(node.get('body'), pc)
            return MultiLabel()
        elif cond_const is False:
            self.visit(node.get('orelse'), pc)
            return MultiLabel()

        cond_taint = self.visit(node.get('test'), pc)
        new_pc = pc.merge(cond_taint)
        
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
        max_iterations = 50

        for _ in range(max_iterations):
            prev_state_repr = str(accumulated_state)
            
            # Reset the analyzer state to the accumulated state for the current iteration
            self.state = accumulated_state.copy()
            
            # Reevaluate the condition inside the loop
            cond_taint = self.visit(node.get('test'), pc)
            loop_pc = pc.merge(cond_taint)
            self.visit(node.get('body'), loop_pc)
            
            # Merge the state resulting from the body into the accumulator
            after_body_state = self.state
            accumulated_state = accumulated_state.merge(after_body_state)
            
            if str(accumulated_state) == prev_state_repr:
                break

        self.state = accumulated_state
        return MultiLabel()
    
    def visit_FunctionDef(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        func_name = node.get('name')
        self.log(f"[SCOPE PUSH] Entering function '{func_name}'")

        # Create an empty local scope so as not to interfere with the global scope
        self.scope_stack.append(MultiLabelling())

        for stmt in node.get('body', []):
            self.visit(stmt, pc)

        self.scope_stack.pop()
        self.log(f"[SCOPE POP] Exiting function '{func_name}'")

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
    
    def _evaluate(self, node: Dict[str, Any]) -> Any | None:
        if not node:
            return None
            
        # Handle simple values
        if node['ast_type'] == 'Constant':
            return node.get('value')
            
        # Handle Index wrapper
        if node['ast_type'] == 'Index':
            return self._evaluate(node.get('value'))
            
        # Handle Binary Operations
        if node['ast_type'] == 'BinOp':
            left = self._evaluate(node.get('left'))
            right = self._evaluate(node.get('right'))
            op = node.get('op', {}).get('ast_type')
            
            # If either side is unknown/dynamic, we can't evaluate the result
            if left is None or right is None:
                return None
                
            try:
                if op == 'Add': return left + right
                if op == 'Sub': return left - right
                if op == 'Mult': return left * right
                if op == 'Div': return left / right
            except:
                return None
        
        if node['ast_type'] == 'Compare':
            left = self._evaluate(node.get('left'))
            ops = node.get('ops', [])
            comparators = node.get('comparators', [])
            
            if not ops or not comparators:
                return None
                
            right = self._evaluate(comparators[0])
            op_type = ops[0].get('ast_type')
            
            if left is None or right is None:
                return None
                
            try:
                if op_type == 'Eq': return left == right
                if op_type == 'NotEq': return left != right
                if op_type == 'Gt': return left > right
                if op_type == 'Lt': return left < right
                if op_type == 'GtE': return left >= right
                if op_type == 'LtE': return left <= right
            except:
                return None

                
        return None

    # This is where the we check to see if the sources of a multilabel collide with the sinks of a given pattern
    def check_sinks(self, sink_patterns: list, ml: MultiLabel, var_name: str, lineno: int):
        flat_ml = ml.flatten_taint()
        
        for p in sink_patterns:
            if flat_ml.check_if_exists_by_pattern(p.name):
                label = flat_ml.get_label(p.name)
                for src, san_chain, is_implicit in label.taints:
                    self.vulnerabilities.report(p, src, (var_name, lineno), list(san_chain), is_implicit)
    
    def get_existing_ml(self, var: str, node: dict, pc: MultiLabel) -> MultiLabel:
        if var not in self.state.map and var != 'self':
            res = MultiLabel()
            self.state.partially_defined.add(var)
            return res
        return self.visit(node, pc)
        