# Building and releasing

Commands run from the repository root on Windows, in an activated virtual environment (see
[Run from source](../README.md#run-from-source)). Replace `x.y.z` with the version number.

## Build the app (PyInstaller)

```bash
pip install -r requirements-dev.txt
python -m PyInstaller --noconfirm "PyPass Manager.spec"
```

The result is `dist\PyPass Manager\PyPass Manager.exe`, a portable one-folder build. You can zip the
whole folder and share it. The recipe is [PyPass Manager.spec](../PyPass%20Manager.spec).

## Build the installer (Inno Setup)

1. Install [Inno Setup 6](https://jrsoftware.org/isdl.php).
2. Build the app as above.
3. Compile the script:

   ```bash
   "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\PyPassManager.iss
   ```

The result is `installer\Output\PyPass-Manager-Setup-x.y.z.exe`, a per-user installer with shortcuts
and an uninstaller. The version comes from `MyAppVersion` in
[installer/PyPassManager.iss](../installer/PyPassManager.iss), which you can override with
`/DMyAppVersion=x.y.z`.

Keep these two behaviors when editing the script:

- Never change `AppId`. Windows uses it to recognize upgrades.
- The uninstaller must not remove the vault in `%USERPROFILE%\.pypass_manager`.

## Release by tag

Every push to a branch and every pull request runs the tests
([ci.yml](../.github/workflows/ci.yml)). Pushing a `vx.y.z` tag runs
[release.yml](../.github/workflows/release.yml), which tests, builds the app and installer, and
publishes a GitHub Release with `PyPass-Manager-Setup-x.y.z.exe` and
`PyPass-Manager-x.y.z-portable.zip`.

1. Set the new version in all three places:
   - `APP_VERSION` in `config/settings.py`
   - `filevers`, `prodvers`, `FileVersion` and `ProductVersion` in `version_info.txt`
   - the default `MyAppVersion` in `installer/PyPassManager.iss`
2. Commit, tag and push:

   ```bash
   git commit -am "Release x.y.z"
   git tag vx.y.z
   git push origin main vx.y.z
   ```

The workflow stops if the tag does not match `APP_VERSION`. It does not check the other two files.

Release builds are not code-signed.
