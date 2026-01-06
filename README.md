# Setup

To setup simply run the setup script:
```sh
./setup.sh
```

To check if the correct python version is being used, run ```which python```.

## Run

```sh
python py_analyser.py slice/1a-basic-flow.py pattern/1a-basic-flow.patterns.json --debug
```

```sh
python py_analyser.py slice/1b-basic-flow.py pattern/1b-basic-flow.patterns.json --debug
```

NOTE: ```python3``` might also work instead of ```python```.

To try all available tests and validate the output, run the following:

```sh
./run_all_and_validate.sh
```

If any output displays wrong or missing flows, the program is incomplete regarding that particular test.