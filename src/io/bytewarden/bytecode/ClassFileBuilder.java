package io.bytewarden.bytecode;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Minimal zero-dependency JVMS §4 binary .class emitter (major version 61 = Java 17+,
 * strictly verifiable under java -Xverify:all on both JDK 21 LTS and JDK 25 LTS).
 * Used to synthesize realistic, strictly valid adversarial & benign .class fixtures
 * without needing external bytecode libraries.
 */
public final class ClassFileBuilder {
    public static final int ACC_PUBLIC = 0x0001;
    public static final int ACC_STATIC = 0x0008;
    public static final int ACC_SUPER = 0x0020;

    private final String className;
    private final String superName;
    private final List<String> interfaces = new ArrayList<>();
    private final ByteArrayOutputStream cpBytes = new ByteArrayOutputStream();
    private int cpCount = 1;
    private final Map<String, Integer> utf8Cache = new HashMap<>();
    private final Map<String, Integer> classCache = new HashMap<>();
    private final Map<String, Integer> stringCache = new HashMap<>();
    private final Map<String, Integer> natCache = new HashMap<>();
    private final Map<String, Integer> methodRefCache = new HashMap<>();
    private final Map<String, Integer> fieldRefCache = new HashMap<>();

    private record BuiltMethod(int flags, int nameIdx, int descIdx, int maxStack, int maxLocals, byte[] code) {}
    private record BuiltBootstrap(int mhIdx, int[] args) {}

    private final List<BuiltMethod> methods = new ArrayList<>();
    private final List<BuiltBootstrap> bootstraps = new ArrayList<>();

    public ClassFileBuilder(String internalClassName, String internalSuperName) {
        this.className = internalClassName;
        this.superName = internalSuperName;
        addClass(internalClassName);
        addClass(internalSuperName);
    }

    public ClassFileBuilder addInterface(String internalInterfaceName) {
        interfaces.add(internalInterfaceName);
        addClass(internalInterfaceName);
        return this;
    }

    public int addUtf8(String s) {
        return utf8Cache.computeIfAbsent(s, k -> {
            ByteArrayOutputStream utf = new ByteArrayOutputStream(k.length());
            for (int i = 0; i < k.length(); i++) {
                char c = k.charAt(i);
                if (c >= 0x0001 && c <= 0x007F) {
                    utf.write(c);
                } else if (c <= 0x07FF) {
                    utf.write(0xC0 | ((c >>> 6) & 0x1F));
                    utf.write(0x80 | (c & 0x3F));
                } else {
                    utf.write(0xE0 | ((c >>> 12) & 0x0F));
                    utf.write(0x80 | ((c >>> 6) & 0x3F));
                    utf.write(0x80 | (c & 0x3F));
                }
            }
            byte[] b = utf.toByteArray();
            if (b.length > 65535) {
                throw new IllegalArgumentException("CONSTANT_Utf8 exceeds 65535 bytes");
            }
            cpBytes.write(ClassFileParser.CONSTANT_UTF8);
            writeU2(cpBytes, b.length);
            cpBytes.write(b, 0, b.length);
            return cpCount++;
        });
    }

    public int addClass(String internalName) {
        return classCache.computeIfAbsent(internalName, k -> {
            int u = addUtf8(k);
            cpBytes.write(ClassFileParser.CONSTANT_CLASS);
            writeU2(cpBytes, u);
            return cpCount++;
        });
    }

    public int addString(String value) {
        return stringCache.computeIfAbsent(value, k -> {
            int u = addUtf8(k);
            cpBytes.write(ClassFileParser.CONSTANT_STRING);
            writeU2(cpBytes, u);
            return cpCount++;
        });
    }

    public int addNameAndType(String name, String desc) {
        String key = name + ":" + desc;
        return natCache.computeIfAbsent(key, k -> {
            int ni = addUtf8(name);
            int di = addUtf8(desc);
            cpBytes.write(ClassFileParser.CONSTANT_NAME_AND_TYPE);
            writeU2(cpBytes, ni);
            writeU2(cpBytes, di);
            return cpCount++;
        });
    }

    public int addMethodRef(String owner, String name, String desc) {
        String key = owner + "." + name + desc;
        return methodRefCache.computeIfAbsent(key, k -> {
            int ci = addClass(owner);
            int nat = addNameAndType(name, desc);
            cpBytes.write(ClassFileParser.CONSTANT_METHODREF);
            writeU2(cpBytes, ci);
            writeU2(cpBytes, nat);
            return cpCount++;
        });
    }

    public int addFieldRef(String owner, String name, String desc) {
        String key = owner + "." + name + ":" + desc;
        return fieldRefCache.computeIfAbsent(key, k -> {
            int ci = addClass(owner);
            int nat = addNameAndType(name, desc);
            cpBytes.write(ClassFileParser.CONSTANT_FIELDREF);
            writeU2(cpBytes, ci);
            writeU2(cpBytes, nat);
            return cpCount++;
        });
    }

    public int addMethodHandle(int refKind, int refIndex) {
        cpBytes.write(ClassFileParser.CONSTANT_METHOD_HANDLE);
        cpBytes.write(refKind);
        writeU2(cpBytes, refIndex);
        return cpCount++;
    }

    public int addInvokeDynamic(int bsmIndex, String name, String desc) {
        int nat = addNameAndType(name, desc);
        cpBytes.write(ClassFileParser.CONSTANT_INVOKE_DYNAMIC);
        writeU2(cpBytes, bsmIndex);
        writeU2(cpBytes, nat);
        return cpCount++;
    }

    public int addBootstrapMethod(int mhIdx, int... args) {
        int idx = bootstraps.size();
        bootstraps.add(new BuiltBootstrap(mhIdx, args));
        return idx;
    }

    public ClassFileBuilder addDefaultConstructor() {
        int superInit = addMethodRef(superName, "<init>", "()V");
        ByteArrayOutputStream code = new ByteArrayOutputStream();
        code.write(0x2A); // aload_0
        code.write(0xB7); // invokespecial
        writeU2(code, superInit);
        code.write(0xB1); // return
        return addMethod(ACC_PUBLIC, "<init>", "()V", 1, 1, code.toByteArray());
    }

    public ClassFileBuilder addMethod(
        int flags,
        String name,
        String desc,
        int maxStack,
        int maxLocals,
        byte[] code
    ) {
        int ni = addUtf8(name);
        int di = addUtf8(desc);
        addUtf8("Code");
        methods.add(new BuiltMethod(flags, ni, di, maxStack, maxLocals, code));
        return this;
    }

    public byte[] build() {
        int thisIdx = addClass(className);
        int superIdx = addClass(superName);
        int codeAttrUtf8 = addUtf8("Code");
        int bsmAttrUtf8 = bootstraps.isEmpty() ? 0 : addUtf8("BootstrapMethods");
        if (cpCount > 65535) {
            throw new IllegalStateException("Constant pool count exceeds JVMS u2 limit: " + cpCount);
        }

        ByteArrayOutputStream out = new ByteArrayOutputStream(512);
        writeU4(out, ClassFileParser.CAFEBABE);
        writeU2(out, 0);   // minor_version
        writeU2(out, 61);  // major_version = 61 (Java 17; valid on JDK 21 & JDK 25)
        writeU2(out, cpCount);
        byte[] cp = cpBytes.toByteArray();
        out.write(cp, 0, cp.length);

        writeU2(out, ACC_PUBLIC | ACC_SUPER);
        writeU2(out, thisIdx);
        writeU2(out, superIdx);

        writeU2(out, interfaces.size());
        for (String iface : interfaces) {
            writeU2(out, addClass(iface));
        }

        writeU2(out, 0); // fields_count = 0

        writeU2(out, methods.size());
        for (BuiltMethod m : methods) {
            writeU2(out, m.flags());
            writeU2(out, m.nameIdx());
            writeU2(out, m.descIdx());
            writeU2(out, 1); // 1 attribute: Code
            writeU2(out, codeAttrUtf8);
            int attrLen = 2 + 2 + 4 + m.code().length + 2 + 2;
            writeU4(out, attrLen);
            writeU2(out, m.maxStack());
            writeU2(out, m.maxLocals());
            writeU4(out, m.code().length);
            out.write(m.code(), 0, m.code().length);
            writeU2(out, 0); // exception_table_length
            writeU2(out, 0); // attributes_count
        }

        if (bootstraps.isEmpty()) {
            writeU2(out, 0); // class attributes_count
        } else {
            writeU2(out, 1);
            writeU2(out, bsmAttrUtf8);
            ByteArrayOutputStream bsmPayload = new ByteArrayOutputStream();
            writeU2(bsmPayload, bootstraps.size());
            for (BuiltBootstrap b : bootstraps) {
                writeU2(bsmPayload, b.mhIdx());
                writeU2(bsmPayload, b.args().length);
                for (int a : b.args()) {
                    writeU2(bsmPayload, a);
                }
            }
            byte[] bp = bsmPayload.toByteArray();
            writeU4(out, bp.length);
            out.write(bp, 0, bp.length);
        }

        return out.toByteArray();
    }

    public static void emitOpU2(ByteArrayOutputStream code, int op, int u2) {
        code.write(op);
        writeU2(code, u2);
    }

    private static void writeU2(ByteArrayOutputStream out, int v) {
        out.write((v >>> 8) & 0xFF);
        out.write(v & 0xFF);
    }

    private static void writeU4(ByteArrayOutputStream out, int v) {
        out.write((v >>> 24) & 0xFF);
        out.write((v >>> 16) & 0xFF);
        out.write((v >>> 8) & 0xFF);
        out.write(v & 0xFF);
    }
}
