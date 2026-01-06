import ast
import astexport.export
import json
import argparse
import sys
from pathlib import Path
from py_labeler import VulnerabilityLabeler

def parse_arguments():
    parser = argparse.ArgumentParser()
    parser.add_argument("source_file", type=Path)
    parser.add_argument("vuln_file", type=Path)
    parser.add_argument("--debug", action="store_true")
    return parser.parse_args()

def main():
    args = parse_arguments()

    if not args.source_file.exists():
        sys.exit(f"Error: Source file '{args.source_file}' not found.")
    if not args.vuln_file.exists():
        sys.exit(f"Error: Vulnerability file '{args.vuln_file}' not found.")

    try:
        with open(args.source_file, 'r', encoding='utf-8') as f:
            source_code = f.read()
        tree = ast.parse(source_code)
        ast_dict = astexport.export.export_dict(tree)

        if args.debug:
            debug_dir = Path("tree")
            debug_dir.mkdir(parents=True, exist_ok=True)
            
            debug_file = debug_dir / f"{args.source_file.name}_tree.json"
            with open(debug_file, "w") as outfile:
                json.dump(ast_dict, outfile, indent=2)
            print(f"Debug AST saved to {debug_file}")

        with open(args.vuln_file, 'r', encoding='utf-8') as f:
            vuln_dict = json.load(f)
        labeler = VulnerabilityLabeler(vuln_dict, debug=args.debug)
        labeler.analyze(ast_dict)

        output_filename = args.source_file.stem + ".output.json"
        output_path = Path("output") / output_filename
        output_path.parent.mkdir(parents=True, exist_ok=True)

        results = labeler.vulnerabilities.detected

        with open(output_path, "w") as outfile:
            json.dump(results, outfile, indent=4)
        
        print(f"Analysis complete. Output saved to {output_path}")

    except SyntaxError as e:
        sys.exit(f"Syntax Error in {args.source_file}: {e}")
    except Exception as e:
        sys.exit(f"An unexpected error occurred: {e}")

if __name__ == "__main__":
    main()