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
        # Add a new source with an empty sanitizer chain
        self.taints.add(((name, line), ()))

    def add_sanitizer(self, name: str, line: int):
        # Append this sanitizer to ALL existing flows in this label
        new_taints = set()
        sanitizer = (name, line)
        for source, chain in self.taints:
            # Create a new chain with the new sanitizer appended
            new_taints.add((source, chain + (sanitizer,)))
        self.taints = new_taints
    
    def copy(self) -> Label:
        new_label = Label()
        new_label.taints = self.taints.copy()
        return new_label

    def combine(self, other: Label) -> Label:
        new_label = self.copy()
        # Union of flows: This preserves distinct paths (one sanitized, one not)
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
    # Defines a list of Patterns: List[Pattern]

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
            # EXISTING VULNERABILITY: Do NOT increment last_num
            if new_flow not in found_entry['flows']:
                found_entry['flows'].append(new_flow)
        else:
            # NEW VULNERABILITY: This is where the logic belongs
            
            # 2. Check and Initialize if it's the first time we see this Pattern
            if pattern.name not in self.last_num:
                self.last_num[pattern.name] = 1
            
            entry = {
                # Use the current number
                "vulnerability": f"{pattern.name}_{self.last_num[pattern.name]}",
                "source": list(source),
                "sink": list(sink),
                "flows": [new_flow]
            }
            self.detected.append(entry)
            
            # 3. Increment for the next one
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

    def log(self, message: str):
        if self.debug:
            print(f"[DEBUG] {message}", file=sys.stderr)

    def analyze(self, ast_root: Dict[str, Any]):
        initial_pc = MultiLabel()
        # Remove Module node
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

            # --- Default Fallback ---
            case _:
                print("Error: Unknown node type")

    # --------------------------------------------------------------------------
    # EXPRESSIONS
    # --------------------------------------------------------------------------

    def visit_Constant(self, node: Dict[str, Any], pc: MultiLabel)  -> MultiLabel:
        # Constants don't affect integrity
        return MultiLabel()

    def visit_Name(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        # Used when the name of a variable is read. It has 2 possible contexts: 'Store' and 'Load'. 'Store' is for when
        # the variable will be assigned a new value and will only be useful for assign in our case. 'Load' is for
        # when the value of the variable is used like in an expression.
        
        var_name = node.get('id')
        ctx = node.get('ctx', {}).get('ast_type')
        lineno = node.get('lineno', 0)

        if ctx == 'Load':
            # check if theres variable initialized with this name
            existing_ml = self.labelling.get_multilabel(var_name)
            
            # create new label
            result_ml = existing_ml.combine(pc)

            # check if it acts as source, sanitizer and add it to current label
            source_patterns = self.policy.get_patterns_for_source(var_name)
            for p in source_patterns:
                self.log(f"Variable '{var_name}' acts as source for {p.name}")
                result_ml.add_source(p.name, var_name, lineno)

            sanitizer_patterns = self.policy.get_patterns_for_sanitizer(var_name)
            for p in sanitizer_patterns:
                result_ml.add_sanitizer(p.name, var_name, lineno)

            # If sink report it
            sink_patterns = self.policy.get_patterns_for_sink(var_name)
            for p in sink_patterns:
                if result_ml.check_if_exists_by_pattern(p.name):
                    label = result_ml.get_label(p.name)
                    for src, san_chain in label.taints:
                        self.vulnerabilities.report(
                            p, src, (var_name, lineno), list(san_chain))
            return result_ml
            
        return pc

    def visit_BinOp(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        left = self.visit(node.get('left'), pc)
        right = self.visit(node.get('right'), pc)
        return left.combine(right)

    def visit_Call(self, node: Dict[str, Any], pc: MultiLabel) -> MultiLabel:
        func_node = node.get('func')
        func_name = self._get_name(func_node)
        lineno = func_node.get('lineno', 0)

        self.log(f"Analyzing call to '{func_name}'")

        # 1. Analyze Arguments
        args_ml = MultiLabel()
        for arg in node.get('args', []):
            arg_ml = self.visit(arg, pc)
            args_ml = args_ml.combine(arg_ml)

        # 2. Analyze Function Calls
        sink_patterns = self.policy.get_patterns_for_sink(func_name)
        for p in sink_patterns:
            if args_ml.check_if_exists_by_pattern(func_name):
                label = args_ml.labels.get(p.name)
                for src, san_chain in label.taints:
                    self.log(f"!! Vulnerability found: Call Sink '{func_name}' with Source {src}")
                    self.vulnerabilities.report(
                        p, src, (func_name, lineno), list(san_chain))

        # 3. Handle Return Value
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

    # --------------------------------------------------------------------------
    # STATEMENTS
    # --------------------------------------------------------------------------

    def visit_Assign(self, node: Dict[str, Any], pc: MultiLabel):
        lineno = node.get('lineno', 0)
        
        # 1. Evaluate RHS (Right Hand Side)
        rhs_ml = self.visit(node.get('value'), pc)
        
        # 2. Check and Update LHS (Left Hand Side)
        for target in node.get('targets', []):
            if target['ast_type'] == 'Name':
                var_name = target['id']
                
                # check if it's sink and report it
                sink_patterns = self.policy.get_patterns_for_sink(var_name)
                for p in sink_patterns:
                    if rhs_ml.check_if_exists_by_pattern(p.name):
                        label = rhs_ml.get_label(p.name)
                        for src, san_chain in label.taints:
                            self.vulnerabilities.report(
                                p, src, (var_name, lineno), list(san_chain))

                # UPDATE: Propagate taint to variable
                self.labelling.set_multilabel(var_name, rhs_ml)
                self.log(f"Assigned taint to '{var_name}': {rhs_ml}")
        
        return MultiLabel()

    def visit_Expr(self, node: Dict[str, Any], pc: MultiLabel):
        new_ml = self.visit(node.get('value'), pc)
        return new_ml

    # --------------------------------------------------------------------------
    # UTILS
    # --------------------------------------------------------------------------

    def _get_name(self, node):
        if node['ast_type'] == 'Name':
            return node['id']
        if node['ast_type'] == 'Attribute':
            return node['attr'] # simplified for basics
        return "unknown"