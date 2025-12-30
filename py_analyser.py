import ast
import astexport.export
import json
import argparse
import sys
from pathlib import Path
from py_labeler import VulnerabilityLabeler

def parse_arguments():
    parser = argparse.ArgumentParser(description="Analyze Python source code for vulnerabilities.")
    parser.add_argument("source_file", type=Path, help="Path to the python source file")
    parser.add_argument("vuln_file", type=Path, help="Path to the vulnerabilities JSON file")
    parser.add_argument("--debug", action="store_true", help="Enable debug output")
    return parser.parse_args()

def main():
    args = parse_arguments()

    # 1. Validate Input Files
    if not args.source_file.exists():
        sys.exit(f"Error: Source file '{args.source_file}' not found.")
    if not args.vuln_file.exists():
        sys.exit(f"Error: Vulnerability file '{args.vuln_file}' not found.")

    try:
        # 2. Parse Python Code
        print(f"Parsing {args.source_file}...")
        with open(args.source_file, 'r', encoding='utf-8') as f:
            source_code = f.read()

        # Use Python's built-in parser
        tree = ast.parse(source_code)
        ast_dict = astexport.export.export_dict(tree)

        # 3. JsonTree Debug Output
        if args.debug:
            debug_file = f"{args.source_file.name}_tree.json"
            debug_path = Path("tree") / debug_file
            with open(debug_path, "w") as outfile:
                json.dump(ast_dict, outfile, indent=2)
            print(f"Debug AST saved to {debug_path}")

        # 4. Load Vulnerability Patterns
        with open(args.vuln_file, 'r', encoding='utf-8') as f:
            vuln_dict = json.load(f)

        # 5. Run Analysis
        labeler = VulnerabilityLabeler(vuln_dict, debug=args.debug)
        labeler.analyze(ast_dict)

        # 6. Save Results
        output_filename = args.source_file.stem + ".output.json"
        output_path = Path("output") / output_filename
        output_path.parent.mkdir(parents=True, exist_ok=True)

        results = labeler.vulnerabilities.detected

        # 1. Sort the flows INSIDE each vulnerability (Longest chain first)
        for entry in results:
            # Each flow is: ["explicit", [sanitizer_list]]
            # We sort based on the length of sanitizer_list (index 1)
            # reverse=True puts the longest lists first (2 items -> 1 item -> 0 items)
            entry['flows'].sort(key=lambda f: len(f[1]), reverse=True)

        # 2. Sort the main list by vulnerability name (A_1, A_2, B_1...)
        sorted_results = sorted(results, key=lambda x: x['vulnerability'])

        with open(output_path, "w") as outfile:
            json.dump(sorted_results, outfile, indent=4)
        
        print(f"Analysis complete. Output saved to {output_path}")

    except SyntaxError as e:
        sys.exit(f"Syntax Error in {args.source_file}: {e}")
    except Exception as e:
        sys.exit(f"An unexpected error occurred: {e}")

if __name__ == "__main__":
    main()