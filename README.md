# CipherForge

CipherForge is a modular secure data-destruction platform refactored from the original monolithic `data_wipe.py` script into a production-oriented package layout.

## Folder Structure

```text
cipherforge/
+ core/
¦  + secure_delete.py
¦  + disk_wipe_engine.py
¦  + android_wipe.py
¦  + free_space_wipe.py
+ system/
¦  + detect_drives.py
¦  + filesystem_scanner.py
¦  + privilege_check.py
+ certificates/
¦  + certificate_generator.py
¦  + verification_engine.py
+ ui/
¦  + main_window.py
¦  + wipe_controls.py
¦  + android_panel.py
¦  + progress_console.py
+ boot/
¦  + boot_mode_ui.py
¦  + auto_start.py
+ utils/
¦  + logger.py
¦  + hashing.py
¦  + encryption.py
+ __init__.py
main.py
requirements.txt
README.md
```

## Key Capabilities

- Secure file deletion using Gutmann, DoD, and NIST workflows
- Folder shredding and free-space wiping
- Raw-device wipe engine with live-OS safety checks
- Android wipe via ADB with JSON certificate output
- PDF certificate generation with QR verification and SHA-256 proof
- Centralized logging for wipe operations, errors, and certificates
- Boot-mode UI scaffold for future offline or bootable deployments

## Run

```bash
python main.py
```

The legacy entry point still works:

```bash
python data_wipe.py
```

## Security Notes

- The live environment blocks known likely system drives from destructive device wipes.
- For production boot-media scenarios, run the `boot_mode_ui.py` interface from an offline environment.
- Some OS-native free-space wipe helpers require elevated privileges.
