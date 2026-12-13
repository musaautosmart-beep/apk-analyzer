# Third-party notices

APK Security Scanner is released under the [MIT License](LICENSE).

The **scanner engine, CLI and local web app** use only the Python standard library.
The **desktop apps** bundle the components below. All of them permit redistribution
inside a closed or open-source application; their licenses are summarised here
and apply to those components only.

| Component | Used in | License |
|---|---|---|
| [Python](https://www.python.org/) runtime and standard library | Desktop (all) | PSF License 2.0 |
| [OpenSSL](https://www.openssl.org/) (shipped with Python) | Desktop (all) | Apache License 2.0 |
| [pywebview](https://github.com/r0x0r/pywebview) | Desktop (all) | BSD 3-Clause |
| [bottle](https://bottlepy.org/) (pywebview dependency) | Desktop (all) | MIT |
| [proxy_tools](https://github.com/jtushman/proxy_tools) (pywebview dependency) | Desktop (all) | MIT |
| [typing_extensions](https://github.com/python/typing_extensions) | Desktop (all) | PSF License 2.0 |
| [PyObjC](https://github.com/ronaldoussoren/pyobjc) (`pyobjc-core`, Cocoa, WebKit, Quartz, Security, UniformTypeIdentifiers) | Desktop (macOS) | MIT |
| [pythonnet](https://github.com/pythonnet/pythonnet) and [clr_loader](https://github.com/pythonnet/clr-loader) | Desktop (Windows) | MIT |
| [cffi](https://github.com/python-cffi/cffi) / [pycparser](https://github.com/eliben/pycparser) | Desktop (Windows) | MIT / BSD 3-Clause |
| Microsoft WebView2 SDK loader DLLs (bundled by pywebview) | Desktop (Windows) | Microsoft WebView2 SDK license (redistributable) |
| [PyInstaller](https://pyinstaller.org/) bootloader | Desktop (all) | GPL 2.0 **with the PyInstaller bootloader exception**, which allows distributing bundled applications under any license |

Build-time only (not distributed): PyInstaller (GPL 2.0 with bootloader exception),
pyinstaller-hooks-contrib (Apache 2.0 / GPL 2.0), Pillow (MIT-CMU, used to draw the icon),
Inno Setup (Inno Setup License, builds the Windows installer), pytest (MIT).

The system web view (WebKit on macOS, Microsoft Edge WebView2 on Windows) is part of
the operating system and is not bundled.
