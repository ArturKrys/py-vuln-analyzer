#!/bin/bash

if ! command -v python3.12 &> /dev/null; then
    echo "Error: python3.12 was not found on your PATH."
    echo "If using Ubuntu/Debian, try the following:"
    echo "sudo apt update && sudo apt install python3.12 python3.12-venv"
    exit 1
fi

echo "Creating .venv using Python 3.12."
python3.12 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip

echo "Installing astexport."
pip install astexport

echo "------------------------------------------------"
echo "Setup complete."