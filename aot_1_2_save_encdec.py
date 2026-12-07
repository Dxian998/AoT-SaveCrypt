import argparse
import struct


def calc_checksum(payload: bytes) -> int:
    return sum(struct.unpack(f"<{len(payload) // 2}H", payload[: len(payload) & ~1])) & 0xFFFF


def crypt_save(data: bytearray, rounds: int = 1) -> None:
    state = struct.unpack_from("<H", data, 2)[0]
    payload_len = len(data) - 4
    aligned_end = 4 + (payload_len & ~3)

    for offset in range(4, aligned_end, 4):
        for _ in range(rounds):
            state = (1528461393 * state + 52814) & 0xFFFFFFFF
        val = struct.unpack_from("<I", data, offset)[0]
        struct.pack_into("<I", data, offset, val ^ state)

    for offset in range(aligned_end, len(data)):
        data[offset] ^= state & 0xFF


def decrypt_save(in_path: str, out_path: str) -> int:
    with open(in_path, "rb") as f:
        raw = f.read()

    expected_csum = struct.unpack_from("<H", raw, 0)[0]
    for rounds in (1, 3, 2, 0):
        buf = bytearray(raw)
        crypt_save(buf, rounds)
        if calc_checksum(buf[4:]) == expected_csum:
            with open(out_path, "wb") as out:
                out.write(buf)
            return rounds

    raise ValueError("Invalid save file or unsupported round count.")


def encrypt_save(in_path: str, out_path: str, rounds: int = 1) -> None:
    with open(in_path, "rb") as f:
        buf = bytearray(f.read())

    csum = calc_checksum(buf[4:])
    struct.pack_into("<H", buf, 0, csum)
    crypt_save(buf, rounds)

    with open(out_path, "wb") as out:
        out.write(buf)


GAME_ROUNDS = {
    "aot2": 1,
    "aot1": 3,
}


def prompt_rounds() -> int:
    print("Select target game / round count:")
    print("  [1] Attack on Titan 2 (rounds=1)")
    print("  [2] Attack on Titan 1 (rounds=3)")
    print("  [3] Custom rounds")
    choice = input("Choice [1]: ").strip() or "1"
    if choice == "1":
        return 1
    if choice == "2":
        return 3
    if choice == "3":
        return int(input("Enter rounds (e.g. 0, 1, 2, 3): ").strip())
    raise ValueError(f"Invalid selection: {choice}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Attack on Titan 1 & 2 save file decryptor/encryptor")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_dec = sub.add_parser("decrypt", help="Decrypt a save file (auto-detects rounds)")
    p_dec.add_argument("input", help="Encrypted input .dat path")
    p_dec.add_argument("output", help="Decrypted output path")

    p_enc = sub.add_parser("encrypt", help="Encrypt and re-sign a decrypted save file")
    p_enc.add_argument("input", help="Decrypted input path")
    p_enc.add_argument("output", help="Encrypted output .dat path")
    group = p_enc.add_mutually_exclusive_group()
    group.add_argument("--game", choices=["aot1", "aot2"], help="Target game (aot2=1 round, aot1=3 rounds)")
    group.add_argument("--rounds", type=int, help="Explicit LCG rounds per DWORD (0, 1, 2, 3)")

    args = parser.parse_args()
    if args.cmd == "decrypt":
        rounds = decrypt_save(args.input, args.output)
        print(f"Decrypted '{args.input}' -> '{args.output}' (rounds={rounds})")
    elif args.cmd == "encrypt":
        if args.game is not None:
            rounds = GAME_ROUNDS[args.game]
        elif args.rounds is not None:
            rounds = args.rounds
        else:
            rounds = prompt_rounds()
        encrypt_save(args.input, args.output, rounds)
        print(f"Encrypted & re-signed '{args.input}' -> '{args.output}' (rounds={rounds})")


if __name__ == "__main__":
    main()
