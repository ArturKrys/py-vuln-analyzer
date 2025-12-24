from __future__ import annotations
import json
from collections import deque
from typing import List, Dict, Any, Optional

class VulnerabilityLabeler:
    """
    Traverses the Python AST (in dict format) to label vulnerabilities.
    """
    def __init__(self, vuln_definitions: List[Dict[str, Any]]):
        self.vuln_definitions = vuln_definitions
        self.vulnerabilities: List[Dict[str, Any]] = []
        
        # Tracks current scope/context (variables and their taint status)
        self.active_contexts: List[Dict[str, Any]] = [{}] 
        
        # Stack to track implicit flows (e.g., inside 'if' conditions)
        self.implicit_sources: deque = deque()

    def analyze(self, ast_root: Dict[str, Any]):
        """
        Main entry point. Starts traversal at the root.
        """
        # The root is usually a 'Module' containing a 'body' list
        self.visit(ast_root)

    def visit(self, node: Any):
        """
        Generic dispatcher. Looks at the 'ast_type' and calls the appropriate method.
        Example: If ast_type is 'Assign', calls self.visit_Assign(node)
        """
        if isinstance(node, list):
            for item in node:
                self.visit(item)
            return

        if not isinstance(node, dict) or 'ast_type' not in node:
            return

        node_type = node['ast_type']
        
        # Dynamically find the method named 'visit_NodeTypeName'
        visitor_method = getattr(self, f"visit_{node_type}", self.generic_visit)
        visitor_method(node)

    def generic_visit(self, node: Dict[str, Any]):
        """
        Fallback for nodes we haven't explicitly handled. 
        Recursively visits all children.
        """
        for key, value in node.items():
            if key == 'ast_type': 
                continue
            if isinstance(value, (dict, list)):
                self.visit(value)

    # --------------------------------------------------------------------------
    # NODE HANDLERS (Specific logic for Python AST nodes)
    # --------------------------------------------------------------------------

    def visit_Assign(self, node: Dict[str, Any]):
        """
        Handles explicit flows: x = y
        AST structure: {'targets': [...], 'value': ...}
        """
        # 1. Analyze the right-hand side (the value being assigned)
        # You might want to return the 'taint' status from this visit
        rhs_value = node.get('value')
        self.visit(rhs_value) 
        
        # 2. Analyze the left-hand side (targets)
        # In Python, x = y is an Assign node. 'targets' is a list (e.g. x, y = z)
        for target in node.get('targets', []):
            self.visit(target)
            
            # TODO: YOUR LOGIC HERE
            # If 'rhs_value' was tainted (is a source or comes from a source),
            # you must mark 'target' as tainted in self.active_contexts[-1].
            
            # Example logic (pseudo-code):
            # var_name = target['id']
            # if is_tainted(rhs_value):
            #     self.active_contexts[-1][var_name] = Tainted(...)

    def visit_Call(self, node: Dict[str, Any]):
        """
        Handles function calls: my_func(arg1)
        AST structure: {'func': ..., 'args': [...]}
        """
        # 1. Check the function name (e.g., is it a SINK like 'mark_safe'?)
        func_node = node.get('func')
        self.visit(func_node)
        
        # Extract name if it's a simple identifier
        func_name = func_node.get('id') if func_node.get('ast_type') == 'Name' else None

        # 2. Check arguments
        for arg in node.get('args', []):
            self.visit(arg)
            
            # TODO: YOUR LOGIC HERE
            # Check if this function is a SINK in self.vuln_definitions.
            # If it is a SINK, and 'arg' is tainted, report a vulnerability.
            # if is_sink(func_name) and is_tainted(arg):
            #     self.report_vulnerability(...)
            
            # Check if this function is a SANITIZER.
            # If so, the return value of this Call node is 'clean'.

    def visit_Name(self, node: Dict[str, Any]):
        """
        Handles variables: x
        AST structure: {'id': 'x', 'ctx': ...}
        """
        var_name = node.get('id')
        ctx = node.get('ctx', {}).get('ast_type') # 'Load' or 'Store'

        if ctx == 'Load':
            # TODO: YOUR LOGIC HERE
            # We are reading a variable. Check if it is currently tainted 
            # in self.active_contexts.
            # Also, per README: "any non-instantiated variable... should be considered as an entry point"
            pass

    def visit_If(self, node: Dict[str, Any]):
        """
        Handles implicit flows: if (user_input): ...
        AST structure: {'test': ..., 'body': [...], 'orelse': [...]}
        """
        # 1. Check the condition (guard)
        condition = node.get('test')
        self.visit(condition)
        
        # TODO: YOUR LOGIC HERE
        # If 'condition' has tainted data, push it to self.implicit_sources
        
        # 2. Visit the code inside the 'if'
        self.visit(node.get('body'))
        
        # 3. Visit the 'else' block (if any)
        self.visit(node.get('orelse', []))

        # TODO: YOUR LOGIC HERE
        # Pop from self.implicit_sources after leaving the block

    def save_results(self, output_path: Any):
        # (Same save logic as before)
        with open(output_path, "w") as outfile:
            json.dump(self.vulnerabilities, outfile, indent=4)
        print(f"Results saved to: {output_path}")