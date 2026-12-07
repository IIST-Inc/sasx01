# Documentation

The documentation uses IIST WEB_toolkit styling with responsive command tables,
full-width content, and navigation for desktop, tablet, and mobile screens.
Toolkit assets and licenses are included locally; no Node build is required.

Install the documentation dependencies in your Python environment:

```sh
python -m pip install -r requirements.txt
```

From this directory, preview the site on Windows PowerShell:

```powershell
.\serve.ps1
```

On Linux or macOS:

```sh
./serve.sh
```

Open <http://127.0.0.1:8000>. Use `build.ps1` or `build.sh` to build the static
site into `site/`.
