import argparse
import os
import struct
from Crypto.Cipher import AES

AES_KEY = bytes.fromhex("cfe4d7f2de27e317c5e0159fade70f5449664a26bedcaecc67032ba7afa86b23")

MAGIC_TABLE = [
    b"SISU", b"KYOU", b"CHUU", b"KURI", b"HIBI", b"MOTI", b"HEKI", b"PURE",
    b"SEBU", b"UNEI", b"TUUJ", b"MORI", b"HEIG", b"ISEK", b"SIGA", b"TORO",
    b"YAMA", b"SITI", b"MSBI", b"DOTE", b"MONO", b"IYOU", b"YUZA",
]

def load_tables(table_path: str | None = None):
  if table_path is None:
    table_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "aot3_tables.txt")
  tables = {}
  with open(table_path, "r") as f:
    for line in f:
      if "=" in line:
        k, v = line.split("=", 1)
        tables[k.strip()] = bytes.fromhex(v.strip())
  return tables["IV_TABLE"], tables["CASCADE"]

IV_TABLE, CASCADE = load_tables()

def xor_decrypt(buf: bytearray, iv_bytes: bytes) -> None:
  prev = iv_bytes[0]
  for i in range(len(buf)):
    orig = buf[i]
    buf[i] = orig ^ iv_bytes[i] ^ CASCADE[i + 16 * (prev % 0x13)]
    prev = orig

def xor_encrypt(buf: bytearray, iv_bytes: bytes) -> None:
  prev = iv_bytes[0]
  for i in range(len(buf)):
    enc = buf[i] ^ iv_bytes[i] ^ CASCADE[i + 16 * (prev % 0x13)]
    buf[i] = enc
    prev = enc

def decrypt_aot3_save(
    in_path: str, out_json_path: str, type_id: int | None = None
) -> bytes:
  with open(in_path, "rb") as f:
    raw = f.read()

  if raw[:3] in (b'[{"', b"[\n ") or raw[:3] == b"\xef\xbb\xbf":
    with open(out_json_path, "wb") as out:
      out.write(raw)
    print(f"yo '{in_path}' is already JSON lol, copied it straight to '{out_json_path}'")
    return b""

  magic = raw[:4]
  if type_id is None:
    if magic in MAGIC_TABLE:
      type_id = MAGIC_TABLE.index(magic)
    else:
      raise ValueError(f"umm idk this magic {magic!r}, pass --type-id manually")

  version, enc_len = struct.unpack_from("<II", raw, 4)
  if version < 2:
    raise ValueError(f"uhh unsupported header version/flag: {version}")

  len_buf = bytearray(struct.pack("<I", enc_len))
  xor_decrypt(len_buf, IV_TABLE[16 * type_id : 16 * type_id + 16])
  payload_len = min(struct.unpack("<I", len_buf)[0], len(raw) - 12)

  iv_idx = (payload_len + 1) & 0xFF
  iv = IV_TABLE[16 * iv_idx : 16 * iv_idx + 16]

  payload = bytearray(raw[12 : 12 + payload_len])
  aligned_len = payload_len & ~0xF

  if aligned_len > 0:
    cipher = AES.new(AES_KEY, AES.MODE_CBC, iv)
    payload[:aligned_len] = cipher.decrypt(bytes(payload[:aligned_len]))
    last_iv = raw[12 + aligned_len - 16 : 12 + aligned_len]
  else:
    last_iv = iv

  if payload_len > aligned_len:
    tail = bytearray(payload[aligned_len:])
    xor_decrypt(tail, last_iv)
    payload[aligned_len:] = tail

  with open(out_json_path, "wb") as out:
    out.write(payload)
  print(
      f"aight decrypted '{in_path}' -> '{out_json_path}' "
      f"(magic={magic.decode('ascii', errors='replace')}, type_id={type_id}, version={version}, len={len(payload)})"
  )
  return raw[:8]

def encrypt_aot3_save(
    in_json_path: str,
    out_path: str,
    header_8b: bytes | None = None,
    type_id: int | None = None,
) -> None:
  if type_id is None:
    if header_8b is not None and header_8b[:4] in MAGIC_TABLE:
      type_id = MAGIC_TABLE.index(header_8b[:4])
    else:
      raise ValueError("umm gotta give me either type_id or a valid header_8b")

  if header_8b is None:
    header_8b = MAGIC_TABLE[type_id] + struct.pack("<I", 2)

  with open(in_json_path, "rb") as f:
    payload = bytearray(f.read())

  payload_len = len(payload)
  aligned_len = payload_len & ~0xF

  iv_idx = (payload_len + 1) & 0xFF
  iv = IV_TABLE[16 * iv_idx : 16 * iv_idx + 16]

  if aligned_len > 0:
    cipher = AES.new(AES_KEY, AES.MODE_CBC, iv)
    payload[:aligned_len] = cipher.encrypt(bytes(payload[:aligned_len]))
    last_iv = bytes(payload[aligned_len - 16 : aligned_len])
  else:
    last_iv = iv

  if payload_len > aligned_len:
    tail = bytearray(payload[aligned_len:])
    xor_encrypt(tail, last_iv)
    payload[aligned_len:] = tail

  len_buf = bytearray(struct.pack("<I", payload_len))
  xor_encrypt(len_buf, IV_TABLE[16 * type_id : 16 * type_id + 16])

  with open(out_path, "wb") as out:
    out.write(header_8b)
    out.write(len_buf)
    out.write(payload)
  print(
      f"aight re-encrypted '{in_json_path}' -> '{out_path}' "
      f"(magic={header_8b[:4].decode('ascii', errors='replace')}, type_id={type_id}, total_size={12 + payload_len} bytes)"
  )

def prompt_type_id() -> int:
  print("yo pick the save type_id (matches the number in 000000XX.bin):")
  for i, m in enumerate(MAGIC_TABLE):
    print(f"  [{i:2d}] {m.decode('ascii')} (000000{i:02d}.bin)")
  val = input("type_id [21]: ").strip()
  return 21 if not val else int(val)

def main() -> None:
  parser = argparse.ArgumentParser(description="AoT 3 save file decryptor/encryptor (no rabbit hole needed xD)")
  sub = parser.add_subparsers(dest="cmd", required=True)

  p_dec = sub.add_parser("decrypt", help="Decrypt an AoT 3 .bin save to JSON")
  p_dec.add_argument("input", help="Encrypted .bin save path")
  p_dec.add_argument("output", help="Output .json path")
  p_dec.add_argument("--type-id", type=int, default=None, help="Optional type_id (0-22), auto-detected from magic by default")

  p_enc = sub.add_parser("encrypt", help="Encrypt a JSON file back into an AoT 3 .bin save")
  p_enc.add_argument("input", help="Input .json path")
  p_enc.add_argument("output", help="Encrypted .bin output path")
  p_enc.add_argument("--type-id", type=int, default=None, help="Target type_id (0-22, e.g. 21 for 00000021.bin)")

  args = parser.parse_args()
  if args.cmd == "decrypt":
    decrypt_aot3_save(args.input, args.output, args.type_id)
  elif args.cmd == "encrypt":
    tid = args.type_id if args.type_id is not None else prompt_type_id()
    encrypt_aot3_save(args.input, args.output, type_id=tid)

if __name__ == "__main__":
  main()