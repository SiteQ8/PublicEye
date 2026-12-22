# Contributing

A new module for the command line is a class in `publiceye.py`:

1. Give it a static `run(target)` method that returns a dictionary with `module`, `target` and `findings`.
2. Add it to `MODULE_MAP` in `main()` and to the list of modules in the help text.
3. Use `safe_request()` for every web request and `log()` for every message.
4. Add its row to the table in the README, and say whether it touches the target.

The code runs on Python 3.8 and later, and still starts when an optional package is missing.

PublicEye reads and reports. Anything that exploits, overloads or changes a target does not belong here.
