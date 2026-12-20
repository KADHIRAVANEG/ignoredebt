# IgnoreDebt npm launcher

This npm package launches the **separately installed Python CLI**. npm does not install the Python package or Trivy. Linux, Python 3.11 or newer, and Node.js 20 or newer are required.

After the matching `0.2.0a2` Python release is published, install the Python CLI into a dedicated environment, then install the launcher:

```sh
python3 -m venv ~/.local/share/ignoredebt-venv
~/.local/share/ignoredebt-venv/bin/python -m pip install 'ignoredebt==0.2.0a2'
npm install --global ignoredebt@next
IGNOREDEBT_PYTHON=~/.local/share/ignoredebt-venv/bin/python ignoredebt --help
```

Set `IGNOREDEBT_PYTHON` to the Python executable where `ignoredebt` is installed. If omitted, the launcher uses `python3` from `PATH`. All CLI arguments and exit codes are forwarded to the Python package. See the [project README](https://github.com/KADHIRAVANEG/ignoredebt) for review commands, evidence requirements, and limitations.
