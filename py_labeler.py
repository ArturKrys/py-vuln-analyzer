from __future__ import annotations
import json
import sys
from typing import List, Dict, Any, Optional, Set, Tuple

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

    def add_source(self, name: str, line: int):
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
        self.get_label(pattern_name).add_source(source_name, line)

    def add_sanitizer(self, pattern_name: str, sanitizer_name: str, line: int):
        if pattern_name in self.labels:
            self.labels[pattern_name].add_sanitizer(sanitizer_name, line)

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
    
    def __repr__(self):
        return f"MultiLabel({self.labels})"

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
    
    def __repr__(self):
        return str(self.map)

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

    def log(self, message: str):
        if self.debug:
            print(f"[DEBUG] {message}", file=sys.stderr)

    def analyze(self, ast_root: Dict[str, Any]):
        initial_labelling = MultiLabelling()
        initial_pc = MultiLabel()
        self.visit(ast_root, initial_labelling, initial_pc)

    def visit(self, node: Any, labelling: MultiLabelling, pc: MultiLabel) -> MultiLabel:
        if isinstance(node, list):
            for item in node:
                self.visit(item, labelling, pc)
            return MultiLabel()

        if not isinstance(node, dict) or 'ast_type' not in node:
            return MultiLabel()

        node_type = node['ast_type']
        method_name = f"visit_{node_type}"
        visitor = getattr(self, method_name, self.generic_visit)
        
        # self.log(f"Visiting {node_type} at line {node.get('lineno', '?')}")
        return visitor(node, labelling, pc)

    def generic_visit(self, node: Dict[str, Any], labelling: MultiLabelling, pc: MultiLabel) -> MultiLabel:
        result = MultiLabel()
        for key, value in node.items():
            if key == 'ast_type': continue
            if isinstance(value, (dict, list)):
                child_res = self.visit(value, labelling, pc)
                result = result.combine(child_res)
        return result

    # --------------------------------------------------------------------------
    # EXPRESSIONS
    # --------------------------------------------------------------------------

    def visit_Name(self, node: Dict[str, Any], labelling: MultiLabelling, pc: MultiLabel) -> MultiLabel:
        var_name = node.get('id')
        ctx = node.get('ctx', {}).get('ast_type')
        lineno = node.get('lineno', 0)

        if ctx == 'Load':
            # 1. Start with what we know about this variable from memory
            existing_ml = labelling.get_multilabel(var_name)
            
            # We must COPY existing ML because we might add new source info 
            # specific to this usage location, without mutating the memory state itself
            result_ml = existing_ml.combine(MultiLabel())

            # 2. Check if this variable acts as a Source (defined in patterns)
            # e.g., if 'c' is in sources, merely reading 'c' generates taint
            source_patterns = self.policy.get_patterns_for_source(var_name)
            for p in source_patterns:
                self.log(f"Variable '{var_name}' acts as source for {p.name}")
                result_ml.add_source(p.name, var_name, lineno)

            # 3. Handle Uninstantiated Variables (Implicit Sources)
            # If variable is not in memory and not a builtin, treat as generic source
            if var_name not in labelling.map and var_name not in ['True', 'False', 'None', 'print']:
                self.log(f"Uninstantiated variable '{var_name}' treated as generic source")
                for p in self.policy.patterns:
                    result_ml.add_source(p.name, var_name, lineno)

            return result_ml
            
        return MultiLabel()

    def visit_BinOp(self, node: Dict[str, Any], labelling: MultiLabelling, pc: MultiLabel) -> MultiLabel:
        left = self.visit(node.get('left'), labelling, pc)
        right = self.visit(node.get('right'), labelling, pc)
        return left.combine(right)

    def visit_Call(self, node: Dict[str, Any], labelling: MultiLabelling, pc: MultiLabel) -> MultiLabel:
        func_node = node.get('func')
        func_name = self._get_name(func_node)
        lineno = func_node.get('lineno', 0)

        self.log(f"Analyzing call to '{func_name}'")

        # 1. Analyze Arguments
        args_ml = MultiLabel()
        for arg in node.get('args', []):
            arg_ml = self.visit(arg, labelling, pc)
            args_ml = args_ml.combine(arg_ml)

        # 2. Check Sinks (Function Calls)
        sink_patterns = self.policy.get_patterns_for_sink(func_name)
        for p in sink_patterns:
            label = args_ml.labels.get(p.name)
            if label:
                for src, san_chain in label.taints:
                    self.log(f"!! Vulnerability found: Call Sink '{func_name}' with Source {src}")
                    self.vulnerabilities.report(p, src, (func_name, lineno), list(san_chain))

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

    def visit_Assign(self, node: Dict[str, Any], labelling: MultiLabelling, pc: MultiLabel):
        lineno = node.get('lineno', 0)
        
        # 1. Evaluate RHS (Right Hand Side)
        rhs_ml = self.visit(node.get('value'), labelling, pc)
        
        # 2. Check and Update LHS (Left Hand Side)
        for target in node.get('targets', []):
            if target['ast_type'] == 'Name':
                var_name = target['id']
                
                # CHECK: Is the variable being assigned to a SINK?
                # e.g., d = c, where 'd' is in sinks
                sink_patterns = self.policy.get_patterns_for_sink(var_name)
                for p in sink_patterns:
                    # Check if RHS has taint for this pattern
                    label = rhs_ml.labels.get(p.name)
                    if label:
                        for src, san_chain in label.taints:
                            self.log(f"!! Vulnerability found: Variable Sink '{var_name}' with Source {src}")
                            self.vulnerabilities.report(p, src, (var_name, lineno), list(san_chain))

                # UPDATE: Propagate taint to variable
                labelling.set_multilabel(var_name, rhs_ml)
                self.log(f"Assigned taint to '{var_name}': {rhs_ml}")
        
        return MultiLabel()

    def visit_Expr(self, node: Dict[str, Any], labelling: MultiLabelling, pc: MultiLabel):
        self.visit(node.get('value'), labelling, pc)
        return MultiLabel()

    # --------------------------------------------------------------------------
    # UTILS
    # --------------------------------------------------------------------------

    def _get_name(self, node):
        if node['ast_type'] == 'Name':
            return node['id']
        if node['ast_type'] == 'Attribute':
            return node['attr'] # simplified for basics
        return "unknown"