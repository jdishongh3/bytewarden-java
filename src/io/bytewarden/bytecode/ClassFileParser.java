package io.bytewarden.bytecode;

import io.bytewarden.model.SecurityModels;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * From-scratch zero-dependency JVMS §4 binary .class file parser.
 * Parses JDK 8 through JDK 25 (major versions 52..69+) including all 17 constant-pool tags,
 * BootstrapMethods, Code attributes, and exact binary byte-range offsets for lossless patching.
 */
public final class ClassFileParser {
    private ClassFileParser() {}

    public static final int CAFEBABE = 0xCAFEBABE;

    // JVMS §4.4 Constant Pool Tags
    public static final int CONSTANT_UTF8 = 1;
    public static final int CONSTANT_INTEGER = 3;
    public static final int CONSTANT_FLOAT = 4;
    public static final int CONSTANT_LONG = 5;
    public static final int CONSTANT_DOUBLE = 6;
    public static final int CONSTANT_CLASS = 7;
    public static final int CONSTANT_STRING = 8;
    public static final int CONSTANT_FIELDREF = 9;
    public static final int CONSTANT_METHODREF = 10;
    public static final int CONSTANT_INTERFACE_METHODREF = 11;
    public static final int CONSTANT_NAME_AND_TYPE = 12;
    public static final int CONSTANT_METHOD_HANDLE = 15;
    public static final int CONSTANT_METHOD_TYPE = 16;
    public static final int CONSTANT_DYNAMIC = 17;
    public static final int CONSTANT_INVOKE_DYNAMIC = 18;
    public static final int CONSTANT_MODULE = 19;
    public static final int CONSTANT_PACKAGE = 20;

    public record CpEntry(
        int tag,
        String utf8,
        int index1,
        int index2,
        long numericBits
    ) {}

    public record BootstrapMethod(
        int methodHandleIndex,
        int[] bootstrapArguments
    ) {}

    public record RawCodeAttr(
        int attrStartOffset,
        int attrEndOffset,
        int maxStack,
        int maxLocals,
        byte[] code
    ) {}

    public record MethodInfo(
        int accessFlags,
        String name,
        String descriptor,
        int methodStartOffset,
        int methodEndOffset,
        RawCodeAttr codeAttr
    ) {}

    public record ParsedClassFile(
        byte[] rawBytes,
        int minorVersion,
        int majorVersion,
        int constantPoolCount,
        int constantPoolEndOffset,
        CpEntry[] constantPool,
        int accessFlags,
        String className,
        String superName,
        List<String> interfaces,
        List<MethodInfo> methods,
        List<BootstrapMethod> bootstrapMethods,
        String sha256Hex
    ) {
        public String resolveUtf8(int idx) {
            if (idx <= 0 || idx >= constantPool.length || constantPool[idx] == null) {
                return "";
            }
            CpEntry e = constantPool[idx];
            return e.tag() == CONSTANT_UTF8 && e.utf8() != null ? e.utf8() : "";
        }

        public String resolveClass(int idx) {
            if (idx <= 0 || idx >= constantPool.length || constantPool[idx] == null) {
                return "";
            }
            CpEntry e = constantPool[idx];
            if (e.tag() == CONSTANT_CLASS) {
                return resolveUtf8(e.index1());
            }
            return "";
        }

        public String resolveStringConstant(int idx) {
            if (idx <= 0 || idx >= constantPool.length || constantPool[idx] == null) {
                return null;
            }
            CpEntry e = constantPool[idx];
            if (e.tag() == CONSTANT_STRING) {
                return resolveUtf8(e.index1());
            }
            return null;
        }

        public MemberRef resolveMemberRef(int idx) {
            if (idx <= 0 || idx >= constantPool.length || constantPool[idx] == null) {
                return null;
            }
            CpEntry e = constantPool[idx];
            if (e.tag() != CONSTANT_METHODREF
                && e.tag() != CONSTANT_INTERFACE_METHODREF
                && e.tag() != CONSTANT_FIELDREF) {
                return null;
            }
            String owner = resolveClass(e.index1());
            CpEntry nat = (e.index2() > 0 && e.index2() < constantPool.length)
                ? constantPool[e.index2()] : null;
            if (nat == null || nat.tag() != CONSTANT_NAME_AND_TYPE) {
                return null;
            }
            return new MemberRef(owner, resolveUtf8(nat.index1()), resolveUtf8(nat.index2()));
        }

        public MemberRef resolveMethodHandleTarget(int mhIdx) {
            if (mhIdx <= 0 || mhIdx >= constantPool.length || constantPool[mhIdx] == null) {
                return null;
            }
            CpEntry mh = constantPool[mhIdx];
            if (mh.tag() != CONSTANT_METHOD_HANDLE) {
                return null;
            }
            return resolveMemberRef(mh.index2());
        }

        public InvokeDynamicRef resolveInvokeDynamic(int indyIdx) {
            if (indyIdx <= 0 || indyIdx >= constantPool.length || constantPool[indyIdx] == null) {
                return null;
            }
            CpEntry e = constantPool[indyIdx];
            if (e.tag() != CONSTANT_INVOKE_DYNAMIC) {
                return null;
            }
            CpEntry nat = (e.index2() > 0 && e.index2() < constantPool.length)
                ? constantPool[e.index2()] : null;
            String name = nat != null ? resolveUtf8(nat.index1()) : "";
            String desc = nat != null ? resolveUtf8(nat.index2()) : "";
            return new InvokeDynamicRef(e.index1(), name, desc);
        }

        public InvokeDynamicRef resolveConstantDynamic(int condyIdx) {
            if (condyIdx <= 0 || condyIdx >= constantPool.length || constantPool[condyIdx] == null) {
                return null;
            }
            CpEntry e = constantPool[condyIdx];
            if (e.tag() != CONSTANT_DYNAMIC) {
                return null;
            }
            CpEntry nat = (e.index2() > 0 && e.index2() < constantPool.length)
                ? constantPool[e.index2()] : null;
            String name = nat != null ? resolveUtf8(nat.index1()) : "";
            String desc = nat != null ? resolveUtf8(nat.index2()) : "";
            return new InvokeDynamicRef(e.index1(), name, desc);
        }
    }

    public record MemberRef(String owner, String name, String descriptor) {
        public String pretty() {
            return owner + "." + name + descriptor;
        }
    }

    public record InvokeDynamicRef(int bootstrapMethodAttrIndex, String name, String descriptor) {}

    public static ParsedClassFile parse(byte[] raw) {
        return parseInternal(raw, true);
    }

    static ParsedClassFile parseInternal(byte[] raw, boolean copyRaw) {
        if (raw == null || raw.length < 24) {
            throw new IllegalArgumentException("Truncated JVM classfile (< 24 bytes)");
        }
        Cursor c = new Cursor(raw);
        int magic = c.readInt();
        if (magic != CAFEBABE) {
            throw new IllegalArgumentException(
                String.format("Invalid JVM classfile magic: 0x%08X (expected 0xCAFEBABE)", magic)
            );
        }

        int minor = c.readU2();
        int major = c.readU2();
        int cpCount = c.readU2();
        if (cpCount < 1) {
            throw new IllegalArgumentException("Invalid constant_pool_count: " + cpCount);
        }

        CpEntry[] cp = new CpEntry[cpCount];
        for (int i = 1; i < cpCount; i++) {
            int tag = c.readU1();
            switch (tag) {
                case CONSTANT_UTF8 -> {
                    int len = c.readU2();
                    if (len > c.remaining()) {
                        throw new IllegalArgumentException("Truncated CONSTANT_Utf8 length: " + len);
                    }
                    int utfStart = c.pos();
                    c.skip(len);
                    cp[i] = new CpEntry(tag, decodeModifiedUtf8(raw, utfStart, len), 0, 0, 0L);
                }
                case CONSTANT_INTEGER, CONSTANT_FLOAT -> {
                    int bits = c.readInt();
                    cp[i] = new CpEntry(tag, null, 0, 0, Integer.toUnsignedLong(bits));
                }
                case CONSTANT_LONG, CONSTANT_DOUBLE -> {
                    if (i + 1 >= cpCount) {
                        throw new IllegalArgumentException(
                            "Constant pool overflow: 2-slot entry at final index " + i
                        );
                    }
                    long bits = c.readLong();
                    cp[i] = new CpEntry(tag, null, 0, 0, bits);
                    i++; // JVMS §4.4.5: Long and Double occupy 2 constant pool slots
                }
                case CONSTANT_CLASS, CONSTANT_STRING, CONSTANT_METHOD_TYPE, CONSTANT_MODULE, CONSTANT_PACKAGE -> {
                    int idx = c.readU2();
                    cp[i] = new CpEntry(tag, null, idx, 0, 0L);
                }
                case CONSTANT_FIELDREF, CONSTANT_METHODREF, CONSTANT_INTERFACE_METHODREF,
                     CONSTANT_NAME_AND_TYPE, CONSTANT_DYNAMIC, CONSTANT_INVOKE_DYNAMIC -> {
                    int idx1 = c.readU2();
                    int idx2 = c.readU2();
                    cp[i] = new CpEntry(tag, null, idx1, idx2, 0L);
                }
                case CONSTANT_METHOD_HANDLE -> {
                    int refKind = c.readU1();
                    int refIdx = c.readU2();
                    cp[i] = new CpEntry(tag, null, refKind, refIdx, 0L);
                }
                default -> throw new IllegalArgumentException(
                    "Unknown JVMS constant pool tag " + tag + " at index " + i
                );
            }
        }
        int cpEndOffset = c.pos();

        int accessFlags = c.readU2();
        int thisClassIdx = c.readU2();
        int superClassIdx = c.readU2();

        String className = resolveClassFromCp(cp, thisClassIdx);
        String superName = superClassIdx == 0 ? "" : resolveClassFromCp(cp, superClassIdx);

        int ifaceCount = c.readU2();
        List<String> interfaces = new ArrayList<>(ifaceCount);
        for (int i = 0; i < ifaceCount; i++) {
            interfaces.add(resolveClassFromCp(cp, c.readU2()));
        }

        // Skip fields (preserving cursor accuracy and rejecting overflowing lengths)
        int fieldCount = c.readU2();
        for (int i = 0; i < fieldCount; i++) {
            c.skip(6); // access_flags, name_index, descriptor_index
            int attrCount = c.readU2();
            for (int a = 0; a < attrCount; a++) {
                c.skip(2);
                int attrLen = c.readInt();
                if (attrLen < 0 || attrLen > c.remaining()) {
                    throw new IllegalArgumentException("Invalid field attribute length: " + attrLen);
                }
                c.skip(attrLen);
            }
        }

        // Parse methods & Code attributes with exact binary offsets
        int methodCount = c.readU2();
        List<MethodInfo> methods = new ArrayList<>(methodCount);
        for (int i = 0; i < methodCount; i++) {
            int mStart = c.pos();
            int mAccess = c.readU2();
            String mName = resolveUtf8FromCp(cp, c.readU2());
            String mDesc = resolveUtf8FromCp(cp, c.readU2());
            int attrCount = c.readU2();
            RawCodeAttr codeAttr = null;
            for (int a = 0; a < attrCount; a++) {
                int attrStart = c.pos();
                String attrName = resolveUtf8FromCp(cp, c.readU2());
                int attrLen = c.readInt();
                if (attrLen < 0 || attrLen > c.remaining()) {
                    throw new IllegalArgumentException("Invalid method attribute length: " + attrLen);
                }
                int attrPayloadStart = c.pos();
                int attrEnd = attrPayloadStart + attrLen;
                if ("Code".equals(attrName)) {
                    if (codeAttr != null) {
                        throw new IllegalArgumentException("Duplicate Code attribute on method: " + mName + mDesc);
                    }
                    if (attrLen < 12) {
                        throw new IllegalArgumentException("Truncated Code attribute length: " + attrLen);
                    }
                    int maxStack = c.readU2();
                    int maxLocals = c.readU2();
                    int codeLen = c.readInt();
                    if (codeLen < 0 || codeLen > attrLen - 12) {
                        throw new IllegalArgumentException("Corrupt Code attribute length: " + codeLen);
                    }
                    byte[] code = c.readBytes(codeLen);
                    c.seek(attrEnd);
                    codeAttr = new RawCodeAttr(attrStart, attrEnd, maxStack, maxLocals, code);
                } else {
                    c.skip(attrLen);
                }
            }
            methods.add(new MethodInfo(mAccess, mName, mDesc, mStart, c.pos(), codeAttr));
        }

        // Parse class-level attributes (BootstrapMethods for invokedynamic lambda/metafactory analysis)
        int classAttrCount = c.readU2();
        List<BootstrapMethod> bootstraps = new ArrayList<>();
        for (int a = 0; a < classAttrCount; a++) {
            String attrName = resolveUtf8FromCp(cp, c.readU2());
            int attrLen = c.readInt();
            if (attrLen < 0 || attrLen > c.remaining()) {
                throw new IllegalArgumentException("Invalid class attribute length: " + attrLen);
            }
            int payloadStart = c.pos();
            int payloadEnd = payloadStart + attrLen;
            if ("BootstrapMethods".equals(attrName)) {
                if (attrLen < 2) {
                    throw new IllegalArgumentException("Truncated BootstrapMethods attribute: " + attrLen);
                }
                int numBsm = c.readU2();
                for (int b = 0; b < numBsm; b++) {
                    if (c.pos() + 4 > payloadEnd) {
                        throw new IllegalArgumentException("Truncated BootstrapMethods entry #" + b);
                    }
                    int mhIdx = c.readU2();
                    int numArgs = c.readU2();
                    if ((long) numArgs * 2L > payloadEnd - c.pos()) {
                        throw new IllegalArgumentException("Truncated BootstrapMethods arguments for entry #" + b);
                    }
                    int[] bsmArgs = new int[numArgs];
                    for (int k = 0; k < numArgs; k++) {
                        bsmArgs[k] = c.readU2();
                    }
                    bootstraps.add(new BootstrapMethod(mhIdx, bsmArgs));
                }
                c.seek(payloadEnd);
            } else {
                c.skip(attrLen);
            }
        }

        return new ParsedClassFile(
            copyRaw ? Arrays.copyOf(raw, raw.length) : raw,
            minor,
            major,
            cpCount,
            cpEndOffset,
            cp,
            accessFlags,
            className,
            superName,
            interfaces.isEmpty() ? List.of() : List.copyOf(interfaces),
            methods.isEmpty() ? List.of() : List.copyOf(methods),
            bootstraps.isEmpty() ? List.of() : List.copyOf(bootstraps),
            SecurityModels.sha256Hex(raw)
        );
    }

    private static String resolveUtf8FromCp(CpEntry[] cp, int idx) {
        if (idx <= 0 || idx >= cp.length || cp[idx] == null) return "";
        return cp[idx].tag() == CONSTANT_UTF8 && cp[idx].utf8() != null ? cp[idx].utf8() : "";
    }

    private static String resolveClassFromCp(CpEntry[] cp, int idx) {
        if (idx <= 0 || idx >= cp.length || cp[idx] == null) return "";
        return cp[idx].tag() == CONSTANT_CLASS ? resolveUtf8FromCp(cp, cp[idx].index1()) : "";
    }

    public static String decodeModifiedUtf8(byte[] bytes, int offset, int len) {
        int end = offset + len;
        boolean ascii = true;
        for (int i = offset; i < end; i++) {
            if (bytes[i] < 0) {
                ascii = false;
                break;
            }
        }
        if (ascii) {
            return new String(bytes, offset, len, StandardCharsets.ISO_8859_1);
        }
        // Full JVMS §4.4.7 Modified UTF-8 decoder (handles 0xC0 0x80 NUL + 2/3-byte CESU-8 surrogates)
        char[] chars = new char[len];
        int out = 0;
        int i = offset;
        while (i < end) {
            int b1 = bytes[i] & 0xFF;
            if ((b1 & 0x80) == 0) {
                chars[out++] = (char) b1;
                i++;
            } else if ((b1 & 0xE0) == 0xC0 && i + 1 < end) {
                int b2 = bytes[i + 1] & 0xFF;
                if ((b2 & 0xC0) != 0x80) {
                    chars[out++] = '\uFFFD';
                    i++;
                } else {
                    chars[out++] = (char) (((b1 & 0x1F) << 6) | (b2 & 0x3F));
                    i += 2;
                }
            } else if ((b1 & 0xF0) == 0xE0 && i + 2 < end) {
                int b2 = bytes[i + 1] & 0xFF;
                int b3 = bytes[i + 2] & 0xFF;
                if ((b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80) {
                    chars[out++] = '\uFFFD';
                    i++;
                } else {
                    chars[out++] = (char) (((b1 & 0x0F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F));
                    i += 3;
                }
            } else {
                chars[out++] = '\uFFFD';
                i++;
            }
        }
        return new String(chars, 0, out);
    }

    private static final class Cursor {
        private final byte[] buf;
        private int pos = 0;

        Cursor(byte[] buf) {
            this.buf = buf;
        }

        int pos() {
            return pos;
        }

        int remaining() {
            return buf.length - pos;
        }

        void seek(int target) {
            if (target < 0 || target > buf.length) {
                throw new IllegalArgumentException("Classfile seek out of bounds: " + target);
            }
            this.pos = target;
        }

        void skip(int n) {
            if (n < 0 || n > buf.length - pos) {
                throw new IllegalArgumentException("Classfile truncated during skip(" + n + ")");
            }
            pos += n;
        }

        int readU1() {
            if (1 > buf.length - pos) throw new IllegalArgumentException("Unexpected EOF (u1)");
            return buf[pos++] & 0xFF;
        }

        int readU2() {
            if (2 > buf.length - pos) throw new IllegalArgumentException("Unexpected EOF (u2)");
            int v = ((buf[pos] & 0xFF) << 8) | (buf[pos + 1] & 0xFF);
            pos += 2;
            return v;
        }

        int readInt() {
            if (4 > buf.length - pos) throw new IllegalArgumentException("Unexpected EOF (u4)");
            int v = ((buf[pos] & 0xFF) << 24)
                | ((buf[pos + 1] & 0xFF) << 16)
                | ((buf[pos + 2] & 0xFF) << 8)
                | (buf[pos + 3] & 0xFF);
            pos += 4;
            return v;
        }

        long readLong() {
            long hi = Integer.toUnsignedLong(readInt());
            long lo = Integer.toUnsignedLong(readInt());
            return (hi << 32) | lo;
        }

        byte[] readBytes(int n) {
            if (n < 0 || n > buf.length - pos) {
                throw new IllegalArgumentException("Unexpected EOF reading " + n + " bytes");
            }
            byte[] slice = Arrays.copyOfRange(buf, pos, pos + n);
            pos += n;
            return slice;
        }
    }
}
