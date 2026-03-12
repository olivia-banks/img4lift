import argparse
from dataclasses import dataclass
from pathlib import Path
import re
import struct
import subprocess
import sys
import uuid

# libDER ASN.1 tags
ASN1_BOOLEAN = 0x01
ASN1_INTEGER = 0x02
ASN1_BIT_STRING = 0x03
ASN1_OCTET_STRING = 0x04
ASN1_OBJECT_ID = 0x06
ASN1_CONSTRUCTED = 0x2000000000000000
ASN1_CONTEXT_SPECIFIC = 0x8000000000000000
ASN1_CONSTR_SEQUENCE = ASN1_CONSTRUCTED | 0x10
ASN1_IA5_STRING = 0x16
ASN1_CONSTR_SET = ASN1_CONSTRUCTED | 0x11

DER_DEC_NO_OPTS = 0x0
DER_DEC_OPTIONAL = 0x1
DER_DEC_ASN_ANY = 0x2
DER_DEC_SAVE_DER = 0x8

# IMG4 stuff
IMG4_PAYLOAD_FIELDS = [
    ("MAGIC", ASN1_IA5_STRING),
    ("TYPE", ASN1_IA5_STRING),
    ("VERSION", ASN1_IA5_STRING),
    ("DATA", ASN1_OCTET_STRING),
    ("KEYBAG", ASN1_OCTET_STRING),
    ("COMPRESSION", ASN1_CONSTR_SEQUENCE),
]

IMG4_MANIFEST_FIELDS = [
    ("MAGIC", ASN1_IA5_STRING),
    ("VERSION", ASN1_INTEGER),
    ("PROPERTIES", ASN1_CONSTR_SET),
    ("SIGNATURE", ASN1_OCTET_STRING),
    ("CERTIFICATES", ASN1_CONSTR_SEQUENCE),
]

IMG4_RESTORE_INFO_FIELDS = [
    ("MAGIC", ASN1_IA5_STRING),
    ("INFO", ASN1_CONSTR_SET),
]

# X.509 specifics
X509_ITEM_SPECS = {
    "SignedCertCrl": [
        (0x00, ASN1_CONSTR_SEQUENCE, DER_DEC_SAVE_DER), # tbs
        (0x10, ASN1_CONSTR_SEQUENCE, DER_DEC_NO_OPTS),  # sigAlg
        (0x20, ASN1_BIT_STRING, DER_DEC_NO_OPTS),       # sig
    ],
    "TBSCert": [
        (0x00, ASN1_CONTEXT_SPECIFIC | ASN1_CONSTRUCTED | 0, DER_DEC_OPTIONAL), # version
        (0x10, ASN1_INTEGER, DER_DEC_NO_OPTS),                                  # serialNum
        (0x20, ASN1_CONSTR_SEQUENCE, DER_DEC_NO_OPTS),                          # tbsSigAlg
        (0x30, ASN1_CONSTR_SEQUENCE, DER_DEC_NO_OPTS),                          # issuer
        (0x40, ASN1_CONSTR_SEQUENCE, DER_DEC_NO_OPTS),                          # validity
        (0x50, ASN1_CONSTR_SEQUENCE, DER_DEC_NO_OPTS),                          # subject
        (0x60, ASN1_CONSTR_SEQUENCE, DER_DEC_NO_OPTS),                          # subjectPubKey
        (0x70, ASN1_CONTEXT_SPECIFIC | 1, DER_DEC_OPTIONAL),                    # issuerID
        (0x80, ASN1_CONTEXT_SPECIFIC | 2, DER_DEC_OPTIONAL),                    # subjectID
        (0x90, ASN1_CONTEXT_SPECIFIC | ASN1_CONSTRUCTED | 3, DER_DEC_OPTIONAL), # extensions
    ],
    "Validity": [
        (0x00, 0, DER_DEC_ASN_ANY | DER_DEC_SAVE_DER), # notBefore
        (0x10, 0, DER_DEC_ASN_ANY | DER_DEC_SAVE_DER), # notAfter
    ],
    "AttributeTypeAndValue": [
        (0x00, ASN1_OBJECT_ID, DER_DEC_NO_OPTS),       # type
        (0x10, 0, DER_DEC_ASN_ANY | DER_DEC_SAVE_DER), # value
    ],
    "Extension": [
        (0x00, ASN1_OBJECT_ID, DER_DEC_NO_OPTS),    # extnID
        (0x10, ASN1_BOOLEAN, DER_DEC_OPTIONAL),     # critical
        (0x20, ASN1_OCTET_STRING, DER_DEC_NO_OPTS), # extnValue
    ],
    "BasicConstraints": [
        (0x00, ASN1_BOOLEAN, DER_DEC_OPTIONAL), # cA
        (0x10, ASN1_INTEGER, DER_DEC_OPTIONAL), # pathLenConstraint
    ],
    "AlgorithmId": [
        (0x00, ASN1_OBJECT_ID, DER_DEC_NO_OPTS),                          # oid
        (0x10, 0, DER_DEC_ASN_ANY | DER_DEC_OPTIONAL | DER_DEC_SAVE_DER), # params
    ],
    "SubjPubKeyInfo": [
        (0x00, ASN1_CONSTR_SEQUENCE, DER_DEC_NO_OPTS), # algId
        (0x10, ASN1_BIT_STRING, DER_DEC_NO_OPTS),      # pubKey
    ],
}


class ExtractionError(Exception):
    pass


def require(condition, description):
    if not condition:
        raise ExtractionError(description)


def unique(values, description):
    values = set(values)
    require(len(values) == 1, f"{description}: expected one value, found {values}")
    return values.pop()


def tool(*args):
    return subprocess.check_output(["xcrun", *args], text=True)


class Image:
    def __init__(self, path):
        self.path = path
        data = path.read_bytes()
        if data[:4] == b"\xca\xfe\xba\xbe":
            count = struct.unpack_from(">I", data, 4)[0]
            slices = [struct.unpack_from(">5I", data, 8 + 20 * i) for i in range(count)]
            offset, size = unique(
                ((offset, size) for cpu, _, offset, size, _ in slices if cpu == 0x1000007),
                f"{path.name} x86-64 slice",
            )

            data = data[offset:offset + size]

        require(data[:4] == b"\xcf\xfa\xed\xfe", f"{path.name}: expected little-endian Mach-O")
        require(struct.unpack_from("<I", data, 4)[0] == 0x1000007, f"{path.name}: expected x86-64")

        self.data = data
        self.segments = []
        self.relocations = set()
        self.symbols = {}
        self.functions = {}
        self.uuid = None

        position = 32
        for _ in range(struct.unpack_from("<I", data, 16)[0]):
            command, size = struct.unpack_from("<II", data, position)
            if command == 0x19:
                _, _, vm, _, file_offset, file_size = struct.unpack_from("<II16x4Q", data, position)
                self.segments.append((vm, file_offset, file_size))
            elif command == 0x1b:
                self.uuid = str(uuid.UUID(bytes=data[position + 8:position + 24])).upper()
            elif command == 0xb:
                fields = struct.unpack_from("<20I", data, position)
                rel_offset, rel_count = fields[18:20]
                for index in range(rel_count):
                    address, flags = struct.unpack_from("<II", data, rel_offset + index * 8)
                    if flags >> 28 == 0 and (flags >> 25) & 3 == 3:
                        self.relocations.add(address)

            position += size

        require(self.uuid, f"{path.name}: missing UUID")

        for line in tool("nm", "-arch", "x86_64", "-n", str(path)).splitlines():
            match = re.fullmatch(r"([0-9a-fA-F]+)\s+\S\s+(\S+)", line.strip())
            if match:
                self.symbols.setdefault(match[2], []).append(int(match[1], 16))

        labels = []
        for line in tool("llvm-objdump", "--macho", "--arch=x86_64", "--disassemble", str(path)).splitlines():
            match = re.fullmatch(r"(_[^:]+):", line.strip())
            if match:
                name = match[1]
                if labels and self.functions[labels[-1]]:
                    labels = []

                labels.append(name)
                self.functions[name] = []

                continue

            match = re.match(r"\s*([0-9a-f]+):\t[0-9a-f ]+\t([\w.]+)\s*(.*)", line)
            if match:
                operands = match[3].split("##", 1)[0].strip()
                for name in labels:
                    self.functions[name].append(Instruction(int(match[1], 16), match[2], split_operands(operands)))

    def symbol(self, name):
        return unique(self.symbols.get(name, []), f"{self.path.name} symbol {name}")

    def read(self, address, length):
        for vm, offset, size in self.segments:
            if vm <= address and address + length <= vm + size:
                start = offset + address - vm
                return self.data[start:start + length]

        raise ExtractionError(f"{self.path.name}: unmapped address {address:#x}")

    def integer(self, address, size=8):
        return int.from_bytes(self.read(address, size), "little")

    def function(self, name):
        require(self.functions.get(name), f"{self.path.name}: missing function {name}")
        return self.functions[name]


@dataclass(frozen=True)
class Instruction:
    address: int
    op: str
    args: tuple


def split_operands(text):
    return tuple(part.strip() for part in re.split(r",(?![^()]*\))", text) if part.strip())


@dataclass(frozen=True)
class Address:
    base: object
    offset: int = 0


@dataclass(frozen=True)
class Read:
    address: Address


@dataclass(frozen=True)
class Result:
    name: str
    address: int


@dataclass(frozen=True)
class Store:
    address: Address
    value: object
    size: int
    instruction_address: int


@dataclass(frozen=True)
class Call:
    target: object
    args: tuple
    address: int


def argument(index):
    return Address(f"arg{index}")


def shifted(value, displacement):
    match value:
        case Address(base=base, offset=offset):
            return Address(base, offset + displacement)
        case Read() | Result():
            return Address(value, displacement)
        case int():
            return value + displacement
        case _:
            return None


def offset(value, base, description):
    if isinstance(value, Read):
        value = value.address

    require(isinstance(value, Address) and value.base == base, f"{description}: {value!r}")
    return value.offset


def register(name):
    name = name.lstrip("%")
    if name in ("al", "ax", "eax"):
        return "rax"

    for short in ("bx", "cx", "dx", "si", "di", "bp", "sp"):
        if name in (short, "e" + short, short[0] + "l", short + "l"):
            return "r" + short

    match = re.fullmatch(r"(r(?:[89]|1[0-5]))[dwb]?", name)
    return match[1] if match else name


def memory_operand(operand, regs):
    match = re.fullmatch(r"([^()]*)\(%([\w]+)\)", operand)
    if not match:
        return None

    displacement, base = match.groups()
    if base == "rip":
        if displacement.startswith("_"):
            return Address(displacement)

        return None

    try:
        displacement = int(displacement or "0", 0)
    except ValueError:
        return None

    return shifted(regs.get(register(base)), displacement)


# Straight-line x86-64 argument/stack provenance on named success-path blocks.
class Trace:
    argregs = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
    volatile = (*argregs, "rax", "r10", "r11")

    def __init__(self, instructions, decoded_layout=None, property_layout=None):
        self.regs = {reg: argument(i) for i, reg in enumerate(self.argregs)}
        self.regs["rsp"] = Address("stack", 0)
        self.memory = {Address("stack", 8): argument(6), Address("stack", 16): argument(7)}
        self.calls = []
        self.stores = []
        self.comparisons = []
        self.loads = []
        self.decoded_layout = decoded_layout
        self.property_layout = property_layout
        for instruction in instructions:
            self.step(instruction)

    def value(self, operand):
        if operand.startswith("$"):
            try:
                return int(operand[1:], 0)
            except ValueError:
                return None

        if operand.startswith("%"):
            return self.regs.get(register(operand))

        address = memory_operand(operand, self.regs)
        if isinstance(address, Address):
            return self.memory.get(address, Read(address))

        return None

    def assign(self, operand, value, size):
        if operand.startswith("%"):
            self.regs[register(operand)] = value
        else:
            address = memory_operand(operand, self.regs)
            if isinstance(address, Address):
                self.memory[address] = value
                self.stores.append(Store(address, value, size, self.instruction_address))

    def step(self, instruction):
        self.instruction_address = instruction.address
        op, args = instruction.op, instruction.args
        if op.startswith("call") and len(args) == 1:
            target = self.value(args[0][1:]) if args[0].startswith("*") else args[0]
            values = tuple(self.regs.get(reg) for reg in self.argregs)
            values += tuple(self.memory.get(shifted(self.regs["rsp"], i * 8)) for i in range(2))
            self.calls.append(Call(target, values, instruction.address))

            if target == "_DERDecodeSeqNext" and self.decoded_layout:
                for field, displacement in self.decoded_layout.items():
                    self.memory[shifted(values[1], displacement)] = Result(field, instruction.address)

            if target == "_DERImg4DecodeProperty" and self.property_layout:
                for field, displacement in self.property_layout.items():
                    self.memory[shifted(values[2], displacement)] = Result(field, instruction.address)

            for reg in self.volatile:
                self.regs.pop(reg, None)

            self.regs["rax"] = Result(str(target), instruction.address)
            return

        if op.startswith("push") and len(args) == 1:
            value = self.value(args[0])
            self.regs["rsp"] = shifted(self.regs["rsp"], -8)
            self.memory[self.regs["rsp"]] = value
            return

        if op.startswith("pop") and len(args) == 1:
            self.assign(args[0], self.memory.get(self.regs["rsp"]), 8)
            self.regs["rsp"] = shifted(self.regs["rsp"], 8)
            return

        if len(args) == 1:
            if op.startswith(("inc", "dec")) and args[0].startswith("%"):
                self.assign(args[0], shifted(self.value(args[0]), 1 if op.startswith("inc") else -1), 8)
            elif args[0].startswith("%") and not op.startswith(("j", "test")):
                self.assign(args[0], None, 0)

            return

        if len(args) != 2:
            return

        source, destination = args
        size = {"q": 8, "l": 4, "w": 2, "b": 1}.get(op[-1], 0)
        if op.startswith("mov") and not op.startswith("movs") and size:
            value = self.value(source)
            if isinstance(value, Read):
                self.loads.append((value.address, size))

            self.assign(destination, value, size)
        elif op.startswith("lea"):
            self.assign(destination, memory_operand(source, self.regs), size)
        elif op.startswith(("add", "sub")):
            value = self.value(source)
            if isinstance(value, Read):
                self.loads.append((value.address, size))

            old = self.value(destination)
            self.assign(destination, shifted(old, value if op.startswith("add") else -value)
                        if isinstance(value, int) else None, size)
        elif op.startswith("xor") and source == destination:
            self.assign(destination, 0, size)
        elif op.startswith("and") and source == "$0x0":
            self.assign(destination, 0, size)
        elif op.startswith("cmp"):
            self.comparisons.append((self.value(source), self.value(destination)))
        elif op.startswith(("test", "j")):
            pass
        elif destination.startswith("%"):
            self.assign(destination, None, size)

    def call(self, name):
        calls = [call for call in self.calls if call.target == name]
        require(len(calls) == 1, f"expected one call to {name}, found {len(calls)}")
        return calls[0]

    def stores_to(self, base):
        return [store for store in self.stores if store.address.base == base]


def ordered_offsets(stores, count, description):
    offsets = sorted({store.address.offset for store in stores})
    require(len(offsets) == count, f"{description}: {offsets}")
    return offsets


def extract(image, crypto):
    def trace(name, **kwargs):
        return Trace(image.function(name), **kwargs)

    abi = {}

    def save(name, value, maximum=0x100000):
        require(isinstance(value, int) and 0 <= value <= maximum, f"{name}: {value!r}")
        abi[name] = value
        return value

    # DERItem and DERSequence
    seq = trace("_DERDecodeSeqContentInit")
    stores = seq.stores_to("arg1")
    seq_offsets = ordered_offsets(stores, 2, "DER sequence stores")

    data = unique(
        (s.value.address.offset for s in stores
         if isinstance(s.value, Read) and s.value.address.base == "arg0"),
        "DERItem data offset")
    length = unique(
        (addr.offset for addr, width in seq.loads
         if addr.base == "arg0" and addr.offset != data and width == 8),
        "DERItem length offset")

    save("DER_ITEM_DATA", data)
    save("DER_ITEM_LENGTH", length)
    save("DER_ITEM_SIZE", max(data, length) + 8)

    # nextItem starts out as a copy of the item's data pointer; the other field is the end
    item_data = Read(Address("arg0", data))
    seq_next = unique((s.address.offset for s in stores if s.value == item_data),
                      "sequence start store")
    seq_end = unique((off for off in seq_offsets if off != seq_next), "sequence end")

    save("DER_SEQUENCE_NEXT", seq_next)
    save("DER_SEQUENCE_END", seq_end)
    save("DER_SEQUENCE_SIZE", seq_offsets[-1] + 8)

    # DERDecodedInfo
    decode = trace("_DERDecodeItemPartialBufferGetLength")
    decoded_offsets = ordered_offsets(decode.stores_to("arg1"), 3, "DERDecodedInfo stores")

    # SeqNext loads content.data and then content.length to find the next item (doesn't load is tag)
    seq_next_fn = trace("_DERDecodeSeqNext")
    content = [addr.offset for addr, width in seq_next_fn.loads
               if addr.base == "arg1" and width == 8]
    require(len(content) == 2 and set(content) <= set(decoded_offsets),
            f"sequence-next decoded content loads: {content}")

    decoded_data, decoded_length = content
    decoded_tag = unique((off for off in decoded_offsets if off not in content), "decoded tag")

    save("DER_DECODED_TAG", decoded_tag)
    save("DER_DECODED_DATA", decoded_data)
    save("DER_DECODED_LENGTH", decoded_length)
    save("DER_DECODED_SIZE", decoded_offsets[-1] + 8)

    # Also catches the two loads above being in the opposite order
    require(decoded_length - decoded_data == length - data,
            "DERDecodedInfo content no longer embeds a DERItem")

    # IMG4 ctx
    init = trace("_Img4DecodeInit")
    ctx_size = init.call("___bzero").args[1]
    payload = offset(init.call("_DERImg4DecodePayload").args[1], "arg2", "payload context")
    manifest = offset(init.call("_DERImg4DecodeManifest").args[1], "arg2", "manifest context")
    restore = offset(init.call("_DERImg4DecodeRestoreInfo").args[1], "arg2", "restore context")

    save("CONTEXT_SIZE", ctx_size)
    save("CONTEXT_PAYLOAD", payload)
    save("CONTEXT_MANIFEST", manifest)
    save("CONTEXT_RESTORE", restore)

    # Check that the payload initializer agrees on layout.
    payload_init = trace("_Img4DecodeInitPayload")
    payload_arg = payload_init.call("_DERImg4DecodePayload").args[1]
    require(payload_init.call("___bzero").args[1] == ctx_size,
            "payload initializer context size differs")
    require(offset(payload_arg, "arg2", "payload initializer") == payload,
            "payload initializer offset differs")

    # The raw buffer (arg0, arg1) in the context as a DERItem
    ctx_stores = payload_init.stores_to("arg2")
    raw = unique((s.address.offset - data for s in ctx_stores if s.value == argument(0)),
                 "payload raw pointer stores")
    require(any(s.address.offset == raw + length and s.value == argument(1) for s in ctx_stores),
            "payload raw length store")
    save("CONTEXT_PAYLOAD_RAW", raw)

    payload_size = trace("_DERImg4DecodePayload").call("_DERParseSequenceToObject").args[4]
    save("CONTEXT_PAYLOAD_SIZE", payload_size)
    require(payload + payload_size == manifest, "payload area size disagrees with manifest offset")

    # Item specifications have relocatable placement, with [output offset,
    # tag, flags] records. Every section's table uses a fixed triple of 8-byte
    # words so its stride is recovered once and cross-checked on every later
    # call before being saved as a named ABI constant.
    def item_specs(section):
        prefix = "" if section == "IM4C" else "Img4"
        address = image.symbol(f"_DER{prefix}{section}ItemSpecs")
        count_address = image.symbol(f"_DERNum{prefix}{section}ItemSpecs")
        count = image.integer(count_address)
        require(count > 0 and (count_address - address) % count == 0,
                f"{section}: item specification span")
        stride = (count_address - address) // count

        if "DER_ITEM_SPEC_SIZE" in abi:
            require(abi["DER_ITEM_SPEC_SIZE"] == stride,
                    f"{section}: DERItemSpec representation changed")
        else:
            save("DER_ITEM_SPEC_SIZE", stride)
            save("DER_ITEM_SPEC_OFFSET", 0)
            save("DER_ITEM_SPEC_TAG", 8)
            save("DER_ITEM_SPEC_OPTIONS", 16)

        require(stride == 24, f"{section}: unsupported DERItemSpec representation")
        return [struct.unpack("<3Q", image.read(address + i * stride, stride))
                for i in range(count)]

    # Ditto; Apple's real X.509 certificate grammar (_DER{name}ItemSpecs.
    def x509_item_specs(name):
        address = image.symbol(f"_DER{name}ItemSpecs")
        count_address = image.symbol(f"_DERNum{name}ItemSpecs")
        count = image.integer(count_address)
        require(count > 0 and (count_address - address) % count == 0,
                f"X.509 {name}: item specification span")
        stride = (count_address - address) // count
        require(stride == 24, f"X.509 {name}: unsupported DERItemSpec representation")

        return [struct.unpack("<3Q", image.read(address + i * stride, stride))
                for i in range(count)]

    item_size = abi["DER_ITEM_SIZE"]
    for name, expected in X509_ITEM_SPECS.items():
        specs = x509_item_specs(name)
        require(specs == expected, f"X.509 {name}: item specification layout changed")
        save(f"X509_{name.upper()}_SIZE", specs[-1][0] + item_size, 0x1000)

    # Named per-field offsets for the two X.509 destination structs the
    # fuzz target dereferences semantically (every other recovered table
    # above is only ever compared byte-for-byte across two identical
    # calls, never dereferenced -- see target_x509.c's file header).
    extension_specs = x509_item_specs("Extension")
    save("X509_EXTENSION_EXTN_ID", extension_specs[0][0])
    save("X509_EXTENSION_CRITICAL", extension_specs[1][0])
    save("X509_EXTENSION_EXTN_VALUE", extension_specs[2][0])
    basic_constraints_specs = x509_item_specs("BasicConstraints")
    save("X509_BASIC_CONSTRAINTS_CA", basic_constraints_specs[0][0])
    save("X509_BASIC_CONSTRAINTS_PATH_LEN_CONSTRAINT", basic_constraints_specs[1][0])

    sequence_tag = save("DER_TAG_SEQUENCE", item_specs("Payload")[-1][1], (1 << 64) - 1)
    set_tag = save("DER_TAG_SET", item_specs("Manifest")[2][1], (1 << 64) - 1)
    require(sequence_tag & 0xffffffff == 16 and set_tag == sequence_tag + 1,
            "constructed DER tag representation")

    certificate_specs = item_specs("IM4C")
    require(len(certificate_specs) == 2, "certificate property tag table")
    private = save("DER_TAG_PRIVATE_CONSTRUCTED", certificate_specs[0][1] ^
                   int.from_bytes(b"CRTP", "big"), (1 << 64) - 1)
    require(private & 0xffffffff == 0 and certificate_specs[1][1] ==
            (private | int.from_bytes(b"PUBK", "big")), "private constructed tag representation")

    for section, prefix, base, fields in (
        ("Payload", "PAYLOAD", payload, IMG4_PAYLOAD_FIELDS),
        ("Manifest", "MANIFEST", manifest, IMG4_MANIFEST_FIELDS),
        ("RestoreInfo", "RESTORE", restore, IMG4_RESTORE_INFO_FIELDS),
    ):
        specs = item_specs(section)
        require([tag for _, tag, _ in specs] == [tag for _, tag in fields],
                f"{section}: item specification tags changed")

        for (name, _), (field_offset, _, _) in zip(fields, specs):
            save(f"CONTEXT_{prefix}_{name}", base + field_offset)

    # Each verification scheme is a struct of function pointers. Recover each
    # field from the relocated slot that points at a function we know by name.
    descriptor = image.symbol("_kImg4DecodeAppleSecureBootG2HybridScheme3Sha384IM4C")
    descriptor_addresses = sorted({addresses[0] for name, addresses in image.symbols.items()
                                   if name.startswith("_kImg4Decode") and len(addresses) == 1})
    strides = {b - a for a, b in zip(descriptor_addresses, descriptor_addresses[1:])}
    descriptor_size = unique(strides, "implementation descriptor stride")
    save("IMPLEMENTATION_SIZE", descriptor_size)

    for field, name in {
        "DIGEST": "_Img4DecodeComputeDigest",
        "CHAIN": "_Img4DecodeAppleSecureBootG2HybridScheme3Sha384IM4C",
        "SIGNATURE": "_verify_signature_hybrid_scheme3",
        "CERTIFICATE": "_Img4DecodeEvaluateCertificateProperties",
        "DIGEST_SPEC": "_kAMSupportDigestInfoSha384",
    }.items():
        target = image.symbol(name)
        field_offset = unique((i for i in range(0, descriptor_size, 8)
                               if descriptor + i in image.relocations
                               and image.integer(descriptor + i) == target), f"descriptor {field}")
        save("IMPLEMENTATION_" + field, field_offset)

    # ComputeDigest reads the digest length out of its spec struct; find that
    # field from the comparison it does on it.
    digest = trace("_Img4DecodeComputeDigest")
    spec = Read(Address("arg4", abi["IMPLEMENTATION_DIGEST_SPEC"]))
    digest_size_offset = unique((v.address.offset for pair in digest.comparisons for v in pair
                                 if isinstance(v, Read) and v.address.base == spec),
                                "digest specification size access")
    save("DIGEST_SPEC_SIZE_OFFSET", digest_size_offset)

    digest_size = save("SHA384_SIZE",
                       image.integer(image.symbol("_kAMSupportDigestInfoSha384") + digest_size_offset))
    require(digest_size > 0, "digest size is zero")

    # The trust evaluator runs the scheme's digest function three times -- over
    # the manifest, the signed properties, and the payload. arg2 is the output.
    trust = trace("__Img4DecodePerformTrustEvaluationWithCallbacksInternal")

    def descriptor_calls(field):
        target = Read(Address("arg3", abi["IMPLEMENTATION_" + field]))
        return [c for c in trust.calls if c.target == target]

    digest_calls = descriptor_calls("DIGEST")
    require(len(digest_calls) == 3, f"trust evaluator digest calls: {digest_calls}")
    for field, call in zip(("MANIFEST_DIGEST", "PROPERTIES_DIGEST", "PAYLOAD_DIGEST"), digest_calls):
        save("CONTEXT_" + field, offset(call.args[2], "arg1", field))

    # The manifest and payload digests are each followed by a one-byte "valid"
    # flag stored into the context. Look for it just after the call.
    trust_fn = image.function("__Img4DecodePerformTrustEvaluationWithCallbacksInternal")
    for field, call in (("MANIFEST_DIGEST_VALID", digest_calls[0]),
                        ("PAYLOAD_DIGEST_VALID", digest_calls[2])):
        index = next(i for i, instr in enumerate(trust_fn) if instr.address == call.address)
        following = {instr.address for instr in trust_fn[index + 1:index + 8]}
        flag = unique((store.address.offset for store in trust.stores_to("arg1")
                       if store.instruction_address in following
                       and store.size == 1 and store.value == 1),
                      f"{field}: success flag store")
        save("CONTEXT_" + field, flag)

    # Cross-check the digest buffers against the DERItem offsets we already have.
    manifest_raw = save("CONTEXT_MANIFEST_RAW",
                        offset(digest_calls[0].args[0], "arg1", "raw manifest data") - data)
    require(offset(digest_calls[0].args[1], "arg1", "raw manifest length") == manifest_raw + length,
            "manifest raw fields disagree")
    require(offset(digest_calls[2].args[0], "arg1", "raw payload data") == raw + data
            and offset(digest_calls[2].args[1], "arg1", "raw payload length") == raw + length,
            "payload raw fields disagree")
    require(offset(digest_calls[1].args[0], "arg1", "manifest properties data")
            == abi["CONTEXT_MANIFEST_PROPERTIES"] + data,
            "manifest properties disagree with item specification")

    signature_call = unique(descriptor_calls("SIGNATURE"), "manifest verification call")
    require(offset(signature_call.args[2], "arg1", "manifest signature data")
            == abi["CONTEXT_MANIFEST_SIGNATURE"] + data
            and offset(signature_call.args[3], "arg1", "manifest signature length")
            == abi["CONTEXT_MANIFEST_SIGNATURE"] + length,
            "manifest signature disagrees with item specification")

    chain_call = unique(descriptor_calls("CHAIN"), "certificate chain call")
    require(offset(chain_call.args[0], "arg1", "certificate chain data")
            == abi["CONTEXT_MANIFEST_CERTIFICATES"] + data,
            "certificate chain disagrees with item specification")
    certificate_properties = save("CONTEXT_CERTIFICATE_PROPERTIES",
                                  offset(chain_call.args[4], "arg1", "certificate properties data") - data)
    require(offset(chain_call.args[5], "arg1", "certificate properties length")
            == certificate_properties + length, "certificate property fields disagree")

    parse_properties = trust.call("_DERImg4DecodeParseManifestProperties")
    save("CONTEXT_MANIFEST_BODY", offset(parse_properties.args[1], "arg1", "manifest body"))
    save("CONTEXT_MANIFEST_DICTIONARY", offset(parse_properties.args[2], "arg1", "manifest dictionary"))

    dictionary_calls = [c for c in trust.calls if c.target == "_Img4DecodeEvaluateDictionaryProperties"]
    require(len(dictionary_calls) == 2 and dictionary_calls[1].args[1] == 1,
            "object dictionary evaluation")
    save("CONTEXT_OBJECT_DICTIONARY", offset(dictionary_calls[1].args[0], "arg1", "object dictionary"))

    require(offset(trace("_Img4DecodeGetPayloadType").call("_DERParseInteger").args[0],
                   "arg0", "payload type accessor") == abi["CONTEXT_PAYLOAD_TYPE"],
            "payload type disagrees with item specification")

    require(all(abi["CONTEXT_" + key] + digest_size <= ctx_size
                for key in ("MANIFEST_DIGEST", "PROPERTIES_DIGEST", "PAYLOAD_DIGEST")),
            "digest stores exceed context size")
    require(restore < ctx_size, "restore context out of bounds")

    # Optional callbacks are called through arg2; the property callback is handed
    # to EvaluateDictionaryProperties.
    callback_offsets = [offset(c.target, "arg2", "optional callback") for c in trust.calls
                        if isinstance(c.target, Read) and c.target.address.base == "arg2"]
    require(len(callback_offsets) == 2, f"unexpected optional callbacks: {callback_offsets}")
    save("CALLBACK_PREVIOUS_MANIFEST", callback_offsets[0])
    save("CALLBACK_FIND_PROPERTY", callback_offsets[1])

    property_offsets = [offset(c.args[2], "arg2", "property callback")
                        for c in trust.calls if c.target == "_Img4DecodeEvaluateDictionaryProperties"]
    save("CALLBACK_PROPERTY", unique(property_offsets, "property callback offset"))
    save("CALLBACK_SIZE", max(callback_offsets + property_offsets) + 8)

    # Field -> offset map for a DERDecodedInfo, used to seed the results of
    # DERDecodeSeqNext while tracing the property decoders. (Block 1's cleanup
    # dropped this when it unrolled the DER_DECODED_* saves; it's needed here.)
    decoded = {"decoded_tag": decoded_tag,
               "decoded_data": decoded_data,
               "decoded_length": decoded_length}

    # The property struct holds the key and value DERItems and the value's tag.
    # Each field is wherever the matching SeqNext result gets stored.
    prop = trace("_DERImg4DecodeProperty", decoded_layout=decoded)
    prop_stores = prop.stores_to("arg2")
    decode_calls = [c for c in prop.calls if c.target == "_DERDecodeSeqNext"]
    require(len(decode_calls) == 3, "property decoder sequence-next call count")

    key_call, value_call = decode_calls[0], decode_calls[1]
    values = {}
    for field, call, source in (
        ("KEY_DATA", key_call, "decoded_data"),
        ("KEY_LENGTH", key_call, "decoded_length"),
        ("VALUE_DATA", value_call, "decoded_data"),
        ("VALUE_LENGTH", value_call, "decoded_length"),
        ("VALUE_TAG", value_call, "decoded_tag"),
    ):
        values[field] = unique((s.address.offset for s in prop_stores
                                if s.value == Result(source, call.address)),
                               f"DER property {field}")
    # The key tag is reserved and written as a literal zero.
    values["KEY_TAG"] = unique((s.address.offset for s in prop_stores if s.value == 0),
                               "DER property reserved key tag")

    for field, value in values.items():
        save("DER_PROPERTY_" + field, value)
    save("DER_PROPERTY_SIZE", max(values.values()) + 8)

    props = {"property_" + field.lower(): value for field, value in values.items()}
    dictionary = trace("_Img4DecodeEvaluateDictionaryProperties",
                       decoded_layout=decoded, property_layout=props)
    callback = unique((c for c in dictionary.calls if c.target == argument(2)),
                      "dictionary property call")

    # The callback gets a property item on the stack; recover its fields from the
    # stores that land in that slot.
    item = callback.args[1]
    require(isinstance(item, Address) and item.base == "stack", "property callback item stack address")
    matching = [s for s in dictionary.stores
                if s.address.base == "stack"
                and item.offset <= s.address.offset < item.offset + abi["DER_PROPERTY_SIZE"]
                and isinstance(s.value, Result)]
    for field, source, width in (("DATA", "decoded_data", 8),
                                 ("LENGTH", "decoded_length", 4),
                                 ("TAG", "property_value_tag", 8)):
        save("PROPERTY_ITEM_" + field,
             unique((s.address.offset - item.offset for s in matching
                     if s.value.name == source and s.size == width), f"callback item {field}"))
    save("PROPERTY_ITEM_SIZE", max(abi["PROPERTY_ITEM_DATA"] + 8,
                                   abi["PROPERTY_ITEM_LENGTH"] + 4,
                                   abi["PROPERTY_ITEM_TAG"] + 8))

    # The cast routines check the blob's total size and two fixed padding runs
    # (memcmp against constant strings).
    for kind, symbol in (("KEY", "_hybrid_scheme3_pubkey_cast"),
                         ("SIGNATURE", "_hybrid_scheme3_signature_cast")):
        cast = trace(symbol)
        total = save(f"HYBRID_{kind}_SIZE",
                     unique((a for a, b in cast.comparisons
                             if isinstance(a, int) and b == argument(1)),
                            f"{kind} length comparison"))
        pads = [c for c in cast.calls if c.target == "_memcmp"]
        require(len(pads) == 2, f"{kind}: expected two padding comparisons")
        for i, pad in enumerate(pads, 1):
            save(f"HYBRID_{kind}_PAD{i}_OFFSET", offset(pad.args[0], "arg0", f"{kind} pad{i}"))
            save(f"HYBRID_{kind}_PAD{i}_SIZE", pad.args[2])
        require(abi[f"HYBRID_{kind}_PAD1_OFFSET"] == 0 and total > abi[f"HYBRID_{kind}_PAD2_OFFSET"],
                f"{kind}: inconsistent padding")

    # Inside the blob, each algorithm's key and signature sit at fixed offsets
    # from the cast's return value.
    hybrid = trace("_verify_signature_hybrid_scheme3")
    key_cast = hybrid.call("_hybrid_scheme3_pubkey_cast")
    signature_cast = hybrid.call("_hybrid_scheme3_signature_cast")
    components = (("KEY", 0, Result("_hybrid_scheme3_pubkey_cast", key_cast.address)),
                 ("SIGNATURE", 2, Result("_hybrid_scheme3_signature_cast", signature_cast.address)))

    for algorithm, name in (("RSA", "_verify_signature_rsa4096_fixed"),
                            ("MLDSA", "_verify_signature_ml_dsa_87")):
        call = hybrid.call(name)
        for kind, arg_index, base in components:
            save(f"HYBRID_{algorithm}_{kind}_OFFSET",
                 offset(call.args[arg_index], base, f"{algorithm} {kind}"))
            save(f"HYBRID_{algorithm}_{kind}_SIZE", call.args[arg_index + 1])

    for kind in ("KEY", "SIGNATURE"):
        require(abi[f"HYBRID_RSA_{kind}_OFFSET"] == abi[f"HYBRID_{kind}_PAD1_SIZE"]
                and abi[f"HYBRID_RSA_{kind}_OFFSET"] + abi[f"HYBRID_RSA_{kind}_SIZE"]
                == abi[f"HYBRID_{kind}_PAD2_OFFSET"]
                and abi[f"HYBRID_{kind}_PAD2_OFFSET"] + abi[f"HYBRID_{kind}_PAD2_SIZE"]
                == abi[f"HYBRID_MLDSA_{kind}_OFFSET"]
                and abi[f"HYBRID_MLDSA_{kind}_OFFSET"] + abi[f"HYBRID_MLDSA_{kind}_SIZE"]
                == abi[f"HYBRID_{kind}_SIZE"], f"{kind}: padding and component sizes disagree")

    rsa = trace("_verify_signature_rsa4096_fixed")
    rsa_init = rsa.call("_ccrsa_pub_init")
    save("RSA_MODULUS_SIZE", rsa_init.args[1])
    save("RSA_EXPONENT_SIZE", rsa_init.args[3])
    require(abi["RSA_MODULUS_SIZE"] + abi["RSA_EXPONENT_SIZE"] == abi["HYBRID_RSA_KEY_SIZE"],
            "RSA public key component sizes disagree")

    unit_trace = Trace(crypto.function("_sizeof_cc_unit"))
    unit = save("CORECRYPTO_UNIT_SIZE", unit_trace.regs.get("rax"))
    require(unit == 8 and abi["RSA_MODULUS_SIZE"] % unit == 0, "unsupported RSA unit size")
    rsa_units = save("RSA_CONTEXT_N", abi["RSA_MODULUS_SIZE"] // unit)

    require(isinstance(rsa_init.args[0], Address), "RSA public context address")
    save("RSA_CONTEXT_N_OFFSET",
         unique((s.address.offset - rsa_init.args[0].offset
                 for s in rsa.stores if s.address.base == rsa_init.args[0].base
                 and s.value == rsa_units and s.size == unit),
                "RSA context count store"))

    # The FIPS self-test's private context should store its unit count at the same offset.
    fips = Trace(crypto.function("_fipspost_post_rsa_sig"))
    private_ctx = fips.call("_ccrsa_import_priv").args[0]
    require(isinstance(private_ctx, Address), "RSA FIPS private context address")
    require(any(s.address == shifted(private_ctx, abi["RSA_CONTEXT_N_OFFSET"])
                and isinstance(s.value, int) and s.value > 0 and s.size == unit
                for s in fips.stores), "RSA public/private context count offset disagreement")

    seed_trace = Trace(crypto.function("_ccmldsa_seed_nbytes_params"))
    save("MLDSA_SEED_SIZE", seed_trace.regs.get("rax"))

    rsa_verify = [c for c in rsa.calls
                  if c.target in ("_ccrsa_verify_pkcs1v15", "_ccrsa_verify_pkcs1v15_digest")]
    oid_offsets = [c.args[1].address.offset for c in rsa_verify if isinstance(c.args[1], Read)]
    save("CORECRYPTO_DIGEST_OID_OFFSET", unique(oid_offsets, "corecrypto digest OID offset"))

    # The full ML-DSA context size is a field in the parameter table, read by its
    # context initializer. Trace records "read plus constant" as Address(Read(...), offset).
    full = Trace(crypto.function("_ccmldsa_full_ctx_init"))
    clear = full.call("_cc_clear").args[0]
    require(isinstance(clear, Address) and isinstance(clear.base, Read)
            and clear.base.address.base == "arg1", "ML-DSA full context size access")

    params = crypto.symbol("_ccmldsa87_params")
    save("MLDSA_FULL_CONTEXT_SIZE", crypto.integer(params + clear.base.address.offset) + clear.offset)
    return abi


def layout_struct(name, size, fields):
    """Emit a C struct with explicit padding so its field offsets match what we recovered."""
    lines = [f"struct {name} {{"]
    end = 0
    for field, ctype, start, width in sorted(fields, key=lambda f: f[2]):
        require(start >= end and start + width <= size, f"{name}.{field}: overlapping/out of range")
        if start > end:
            lines.append(f"\tuint8_t padding_{end:x}[{start - end}];")

        separator = "" if ctype.endswith("*") else " "
        lines.append(f"\t{ctype}{separator}{field};")
        end = start + width

    if end < size:
        lines.append(f"\tuint8_t padding_{end:x}[{size - end}];")

    lines += ["};", "", f'_Static_assert(sizeof(struct {name}) == {size:#x}, "{name} size");']
    for field, _, start, _ in fields:
        lines.append(f'_Static_assert(offsetof(struct {name}, {field}) == {start:#x}, "{name}.{field}");')

    return "\n".join(lines)


def render(abi, image, crypto):
    lines = [
        "/* clang-format Language: C */",
        "#ifndef IMG4VERIFY_GENERATED_ABI_H",
        "#define IMG4VERIFY_GENERATED_ABI_H",
        "",
        f'#define IMG4_ABI_IMAGE4_UUID "{image.uuid}"',
        f'#define IMG4_ABI_CORECRYPTO_UUID "{crypto.uuid}"',
        "",
    ]

    lines.extend(f"#define IMG4_ABI_{name} {value:#x}" for name, value in sorted(abi.items()))

    def field(name, ctype, key, width=8):
        return name, ctype, abi[key], width

    item_size = abi["DER_ITEM_SIZE"]

    def embedded_item(name, prefix):
        start = abi[prefix + "_DATA"] - abi["DER_ITEM_DATA"]
        require(start + abi["DER_ITEM_LENGTH"] == abi[prefix + "_LENGTH"],
                f"{prefix}: incompatible embedded DERItem layout")
        return name, "struct DERItem", start, item_size

    layouts = [
        ("DERItem", "DER_ITEM_SIZE", [
            field("data", "const uint8_t *", "DER_ITEM_DATA"),
            field("length", "size_t", "DER_ITEM_LENGTH"),
        ]),
        ("DERDecoded", "DER_DECODED_SIZE", [
            field("tag", "uint64_t", "DER_DECODED_TAG"),
            embedded_item("content", "DER_DECODED"),
        ]),
        ("DERSequence", "DER_SEQUENCE_SIZE", [
            field("next", "const uint8_t *", "DER_SEQUENCE_NEXT"),
            field("end", "const uint8_t *", "DER_SEQUENCE_END"),
        ]),
        ("DERProperty", "DER_PROPERTY_SIZE", [
            embedded_item("key", "DER_PROPERTY_KEY"),
            field("key_tag", "uint64_t", "DER_PROPERTY_KEY_TAG"),
            embedded_item("value", "DER_PROPERTY_VALUE"),
            field("value_tag", "uint64_t", "DER_PROPERTY_VALUE_TAG"),
        ]),
        ("PropertyItem", "PROPERTY_ITEM_SIZE", [
            field("data", "const uint8_t *", "PROPERTY_ITEM_DATA"),
            field("length", "uint32_t", "PROPERTY_ITEM_LENGTH", 4),
            field("tag", "uint64_t", "PROPERTY_ITEM_TAG"),
        ]),
        ("TrustCallbacks", "CALLBACK_SIZE", [
            field("property", "img4_property_fn", "CALLBACK_PROPERTY"),
            field("previous_manifest", "const void *", "CALLBACK_PREVIOUS_MANIFEST"),
            field("find_property", "const void *", "CALLBACK_FIND_PROPERTY"),
        ]),
        ("DERItemSpec", "DER_ITEM_SPEC_SIZE", [
            field("offset", "size_t", "DER_ITEM_SPEC_OFFSET"),
            field("tag", "uint64_t", "DER_ITEM_SPEC_TAG"),
            field("options", "uint64_t", "DER_ITEM_SPEC_OPTIONS"),
        ]),
        ("DERExtension", "X509_EXTENSION_SIZE", [
            field("extn_id", "struct DERItem", "X509_EXTENSION_EXTN_ID", item_size),
            field("critical", "struct DERItem", "X509_EXTENSION_CRITICAL", item_size),
            field("extn_value", "struct DERItem", "X509_EXTENSION_EXTN_VALUE", item_size),
        ]),
        ("DERBasicConstraints", "X509_BASICCONSTRAINTS_SIZE", [
            field("ca", "struct DERItem", "X509_BASIC_CONSTRAINTS_CA", item_size),
            field("path_len_constraint", "struct DERItem",
                  "X509_BASIC_CONSTRAINTS_PATH_LEN_CONSTRAINT", item_size),
        ]),
        ("IMG4Implementation", "IMPLEMENTATION_SIZE", [
            field("digest", "img4_digest_fn", "IMPLEMENTATION_DIGEST"),
            field("chain", "img4_chain_fn", "IMPLEMENTATION_CHAIN"),
            field("signature", "img4_signature_fn", "IMPLEMENTATION_SIGNATURE"),
            field("certificate", "img4_certificate_fn", "IMPLEMENTATION_CERTIFICATE"),
            field("digest_spec", "const void *", "IMPLEMENTATION_DIGEST_SPEC"),
        ]),
    ]

    lines += ["", "struct IMG4Context {", "\t_Alignas(8) uint8_t bytes[IMG4_ABI_CONTEXT_SIZE];",
              "};", "", '_Static_assert(sizeof(struct IMG4Context) == IMG4_ABI_CONTEXT_SIZE, "context size");']
    
    for name, size, fields in layouts:
        lines += ["", layout_struct(name, abi[size], fields)]
    
    lines.extend(["", "#endif", ""])
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kdk", type=Path, default=Path(__file__).resolve().parents[1] / "kdk")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    extensions = args.kdk / "System/Library/Extensions"

    try:
        image = Image(extensions / "AppleImage4.kext/Contents/MacOS/AppleImage4")
        crypto = Image(extensions / "corecrypto.kext/Contents/MacOS/corecrypto")
        abi = extract(image, crypto)
        content = render(abi, image, crypto)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        if not args.output.exists() or args.output.read_text() != content:
            temp = args.output.with_suffix(".tmp")
            temp.write_text(content)
            temp.replace(args.output)
    except (ExtractionError, OSError, struct.error, subprocess.CalledProcessError) as exc:
        print(f"ABI extraction failed: {exc}", file=sys.stderr)
        return 1
        
    return 0


if __name__ == "__main__":
    sys.exit(main())