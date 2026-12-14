
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

public class WinceTargetedBatch extends GhidraScript {
    private static final int DECOMPILE_TIMEOUT_SEC = 30;

    @Override
    public void run() throws Exception {
        // args: <modules dir> <out dir>; exports file is
        // <modules dir>/<program name>.exports.json, output is
        // <out dir>/<program name>.json
        String modulesDir = getScriptArgs()[0];
        String outDir = getScriptArgs()[1];
        String progName = currentProgram.getName();
        String text = new String(Files.readAllBytes(
            Paths.get(modulesDir + "/" + progName + ".exports.json")),
            StandardCharsets.UTF_8);
        List<Map<String, Object>> exports = parseExports(text);
        long imageBase = currentProgram.getImageBase().getOffset();
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        StringBuilder funcs = new StringBuilder("[\n");
        int n = 0;
        for (Map<String, Object> exp : exports) {
            if (exp.get("forwarder") != null) continue;
            String key = (String) exp.get("key");
            String name = (String) exp.get("name");
            long rva = ((Number) exp.get("rva")).longValue();
            Address addr = toAddr(imageBase + (rva & ~1L));
            try { disassemble(addr); } catch (Exception e) { }
            Function func = getFunctionAt(addr);
            boolean created = false;
            if (func == null) {
                try {
                    func = createFunction(addr,
                        name != null ? name : key);
                    created = true;
                } catch (Exception e) { }
            }
            if (n++ > 0) funcs.append(",\n");
            if (func == null) {
                funcs.append("{\"key\":").append(q(key))
                     .append(",\"decompile_ok\":false}");
                continue;
            }
            StringBuilder r = new StringBuilder("{");
            r.append("\"key\":").append(q(key)).append(",");
            r.append("\"created\":").append(created).append(",");
            r.append("\"body_size\":")
             .append(func.getBody().getNumAddresses()).append(",");
            r.append("\"sig_source\":")
             .append(q(String.valueOf(func.getSignatureSource())))
             .append(",");
            r.append("\"argc_sig\":")
             .append(func.getParameters().length).append(",");
            r.append("\"mangled\":")
             .append(name != null && name.startsWith("?"));
            try {
                DecompileResults dres = decomp.decompileFunction(
                    func, DECOMPILE_TIMEOUT_SEC, monitor);
                if (dres != null && dres.decompileCompleted()) {
                    r.append(",\"decompile_ok\":true");
                    HighFunction hf = dres.getHighFunction();
                    Map<String, Varnode> paramVns =
                        new LinkedHashMap<String, Varnode>();
                    Iterator<HighSymbol> it =
                        hf.getLocalSymbolMap().getSymbols();
                    while (it.hasNext()) {
                        HighSymbol sym = it.next();
                        if (sym.isParameter()) {
                            HighVariable hv = sym.getHighVariable();
                            if (hv != null) paramVns.put(
                                sym.getName(), hv.getRepresentative());
                        }
                    }
                    Map<String, Integer> used =
                        new LinkedHashMap<String, Integer>();
                    for (String pn : paramVns.keySet()) used.put(pn, 0);
                    Iterator<PcodeOpAST> ops = hf.getPcodeOps();
                    while (ops.hasNext()) {
                        PcodeOpAST op = ops.next();
                        for (Varnode inp : op.getInputs()) {
                            for (Map.Entry<String, Varnode> e
                                    : paramVns.entrySet()) {
                                Varnode vn = e.getValue();
                                if (inp.getAddress().equals(vn.getAddress())
                                        && inp.getSize() == vn.getSize()) {
                                    used.put(e.getKey(),
                                             used.get(e.getKey()) + 1);
                                }
                            }
                        }
                    }
                    int argcUsed = 0;
                    for (int v : used.values()) if (v > 0) argcUsed++;
                    r.append(",\"argc_used\":").append(argcUsed);
                } else {
                    r.append(",\"decompile_ok\":false");
                }
            } catch (Exception e) {
                r.append(",\"decompile_ok\":false");
            }
            r.append("}");
            funcs.append(r.toString());
        }
        funcs.append("\n]");
        decomp.dispose();
        Files.write(Paths.get(outDir + "/" + progName + ".json"),
            ("{\"program\":" + q(progName) + ",\"functions\":"
             + funcs.toString() + "}\n").getBytes(StandardCharsets.UTF_8));
        println("WinceTargetedBatch: " + progName + " dumped=" + n);
    }

    static String q(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"') b.append("\\\"");
            else if (c == '\\') b.append("\\\\");
            else if (c == '\n') b.append("\\n");
            else if (c == '\r') b.append("\\r");
            else if (c == '\t') b.append("\\t");
            else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        b.append("\"");
        return b.toString();
    }

    static List<Map<String, Object>> parseExports(String text) {
        List<Map<String, Object>> out = new ArrayList<Map<String, Object>>();
        int i = 0;
        int n = text.length();
        while (i < n) {
            int start = text.indexOf('{', i);
            if (start < 0) break;
            int depth = 0;
            int end = start;
            boolean inStr = false;
            boolean esc = false;
            for (; end < n; end++) {
                char c = text.charAt(end);
                if (inStr) {
                    if (esc) esc = false;
                    else if (c == '\\') esc = true;
                    else if (c == '"') inStr = false;
                } else {
                    if (c == '"') inStr = true;
                    else if (c == '{') depth++;
                    else if (c == '}') {
                        depth--;
                        if (depth == 0) break;
                    }
                }
            }
            out.add(parseObject(text.substring(start, end + 1)));
            i = end + 1;
        }
        return out;
    }

    static Map<String, Object> parseObject(String obj) {
        Map<String, Object> m = new HashMap<String, Object>();
        for (String key : new String[] {"key", "name", "forwarder"}) {
            String pat = "\"" + key + "\"";
            int k = obj.indexOf(pat);
            if (k < 0) continue;
            int c = obj.indexOf(':', k + pat.length());
            if (c < 0) continue;
            int s = c + 1;
            while (s < obj.length() && obj.charAt(s) == ' ') s++;
            if (obj.startsWith("null", s)) {
                m.put(key, null);
            } else if (s < obj.length() && obj.charAt(s) == '"') {
                StringBuilder sb = new StringBuilder();
                for (int j = s + 1; j < obj.length(); j++) {
                    char ch = obj.charAt(j);
                    if (ch == '\\' && j + 1 < obj.length()) {
                        sb.append(obj.charAt(++j));
                    } else if (ch == '"') {
                        break;
                    } else {
                        sb.append(ch);
                    }
                }
                m.put(key, sb.toString());
            }
        }
        int k = obj.indexOf("\"rva\"");
        if (k >= 0) {
            int c = obj.indexOf(':', k);
            if (c >= 0) {
                int s = c + 1;
                while (s < obj.length() && obj.charAt(s) == ' ') s++;
                int e = s;
                while (e < obj.length()
                        && (Character.isDigit(obj.charAt(e))
                            || obj.charAt(e) == '-')) e++;
                try {
                    m.put("rva", Long.parseLong(obj.substring(s, e)));
                } catch (NumberFormatException ex) { }
            }
        }
        return m;
    }
}
