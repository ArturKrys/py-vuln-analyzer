#!/bin/bash

SLICES_DIR="specification-master-slices/slices"
TESTS_DIR="tests"
OUTPUT_DIR="output"
VALIDATOR="validate.py"

echo
find "$SLICES_DIR" "$TESTS_DIR" -type f -name "*.py" | sort | while read -r source_file; do
    
    pattern_file="${source_file%.py}.patterns.json"
    target_out="${source_file%.py}.output.json"
    
    base=$(basename "$source_file" .py)
    my_out="$OUTPUT_DIR/$base.output.json"

    if [ -f "$pattern_file" ]; then
        echo "Running: $base"
        
        python py_analyser.py "$source_file" "$pattern_file" $DEBUG_OPT
        
        if [ -f "$target_out" ]; then
            if [ -f "$my_out" ]; then
                echo "Validating..."
                python "$VALIDATOR" -o "$my_out" -t "$target_out"
            else
                echo "[ERROR] Output file missing: $my_out"
            fi
        else
            echo "[ERROR] No target .output.json found to validate against."
        fi
        
        echo "--------------------------------------------------"
    fi
done

echo "Run complete."