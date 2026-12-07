# Attack on Titan 1/2/3 Save Tools

Python CLI tools to decrypt and re-encrypt/re-sign save files for **Attack on Titan 1**, **Attack on Titan 2**, and **Attack on Titan 3**.

Requires Python 3 and `pycryptodome` (for AOT3):
```powershell
pip install pycryptodome
```
---

## Attack on Titan 3 (`aot3_save_encdec.py`)

This requires `aot3_tables.txt` in the same folder.

### Decrypt
Auto detects `type_id` (`0`-`22`) from the 4-byte magic (`SISU`, `KYOU`, `KURI`, `IYOU`, etc.):
```powershell
python "aot3_save_encdec.py" decrypt 00000021.bin save.json
```

### Encrypt
Pass `--type-id` matching the file number (`0`-`22`), or leave it to pick from the list:
```powershell
python "aot3_save_encdec.py" encrypt save.json 00000021.bin --type-id 21
```

> **Note:** AOT3 crypto, magic IDs, and write paths were verified from `AOT3.exe` in IDA and but **AOT3 save file tests haven't been done yet**.
---

## Attack on Titan 1 & 2 (`aot_1_2_save_encdec.py`)

### Decrypt
Auto detects the round count (`1` for AOT2, `3` for AOT1, `2` for legacy AOT2 migration):
```powershell
python "aot_1_2_save_encdec.py" decrypt input.dat decrypted.bin
```

### Encrypt & Re-sign
Pass `--game` (or leave it to get a quick prompt):
```powershell
# Attack on Titan 2 (rounds=1)
python "aot_1_2_save_encdec.py" encrypt decrypted.bin output.dat --game aot2

# Attack on Titan 1 (rounds=3)
python "aot_1_2_save_encdec.py" encrypt decrypted.bin output.dat --game aot1
```

Tested with AOT1 (`atwin0000.dat`) and AOT2 (`Attack on Titan2_AOT2_PK_WIN0000.dat`) saves.
