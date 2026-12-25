#!/usr/bin/env python3
"""Generate DKIM keys and DNS records. Requires: pip install cryptography."""

import argparse
import base64
import os
from pathlib import Path
import re

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def dns_name(value: str) -> str:
	value = value.rstrip(".")
	labels = value.split(".")
	if not value or len(value) > 253 or any(
		not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
		for label in labels
	):
		raise argparse.ArgumentTypeError("expected a valid ASCII DNS name")
	return value


def main() -> None:
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("domain", type=dns_name, help="signing domain")
	parser.add_argument("selector", type=dns_name, help="DKIM selector")
	parser.add_argument(
		"--output-dir", type=Path, default=Path("."),
		help="output directory for DOMAIN_SELECTOR-dkim-* files (default: current directory)",
	)
	parser.add_argument("--bits", type=int, choices=(2048, 3072, 4096), default=2048)
	args = parser.parse_args()

	owner = f"{args.selector}._domainkey.{args.domain}"
	if len(owner) > 253:
		parser.error("the resulting DNS record name is too long")

	key = rsa.generate_private_key(public_exponent=65537, key_size=args.bits)
	private_pem = key.private_bytes(
		serialization.Encoding.PEM,
		serialization.PrivateFormat.PKCS8,
		serialization.NoEncryption(),
	)
	public_key = key.public_key().public_bytes(
		serialization.Encoding.DER,
		serialization.PublicFormat.SubjectPublicKeyInfo,
	)
	record = "v=DKIM1; k=rsa; p=" + base64.b64encode(public_key).decode("ascii")
	chunks = [record[i : i + 255] for i in range(0, len(record), 255)]
	bind_record = f"{owner}. IN TXT (\n" + "".join(f'    "{chunk}"\n' for chunk in chunks) + ")\n"

	# O_EXCL prevents overwriting an existing key or following a symlink.
	filename_prefix = f"{args.domain}_{args.selector}-dkim"
	private_path = args.output_dir / f"{filename_prefix}-private.pem"
	fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
	with os.fdopen(fd, "wb") as private_file:
		private_file.write(private_pem)

	with (args.output_dir / f"{filename_prefix}-dns.txt").open("x", encoding="ascii") as dns_file:
		dns_file.write(record + "\n")
	with (args.output_dir / f"{filename_prefix}-bind.txt").open("x", encoding="ascii") as bind_file:
		bind_file.write(bind_record)

	print(f"DNS name: {owner}")
	print(f"Files written to {args.output_dir}")


if __name__ == "__main__":
	main()
