// Export a Ghidra program dump for the offline agent adapter:
// functions, strings, xrefs, memory image and basic metadata.
// Usage: -postScript ExportAgentDump.java <output_dir>
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.util.graph.AbstractDependencyGraph;
import java.io.File;
import java.io.FileOutputStream;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class ExportAgentDump extends GhidraScript {
    private static String q(String s) {
        if (s == null) return "\"\"";
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': b.append("\\\\"); break;
                case '"': b.append("\\\""); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int)c));
                    else b.append(c);
            }
        }
        return "\"" + b + "\"";
    }

    private static String hex(Address a) {
        return "0x" + Long.toHexString(a.getOffset());
    }

    private String fnJson(Function f) {
        if (f == null) return "null";
        long size = f.getBody() == null ? 0 : f.getBody().getNumAddresses();
        return "{\"address\":\"" + hex(f.getEntryPoint()) + "\",\"name\":" + q(f.getName())
                + ",\"size\":\"0x" + Long.toHexString(size) + "\"}";
    }

    private Map<Long, Function> funcByAddr = new HashMap<Long, Function>();
    private Function containing(long addr) {
        Address a = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(addr);
        return currentProgram.getFunctionManager().getFunctionContaining(a);
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) { println("ERROR usage: ExportAgentDump.java <out_dir>"); return; }
        File outDir = new File(args[0]);
        outDir.mkdirs();

        // ---- metadata ----
        Memory mem = currentProgram.getMemory();
        // Include all initialized blocks in the default (ram) address space;
        // overlay spaces such as _elfSectionHeaders are excluded. The image
        // interval covers gaps with zeros (read_memory_bytes does the same).
        AddressSpace defSpace = currentProgram.getAddressFactory().getDefaultAddressSpace();
        long base = Long.MAX_VALUE;
        long end = 0;
        for (ghidra.program.model.mem.MemoryBlock b : mem.getBlocks()) {
            println("BLOCK name=" + b.getName() + " start=" + b.getStart() + " end=" + b.getEnd()
                    + " init=" + b.isInitialized() + " space=" + b.getStart().getAddressSpace().getName());
        }
        for (ghidra.program.model.mem.MemoryBlock b : mem.getBlocks()) {
            if (!b.isInitialized()) continue;
            if (!b.getStart().getAddressSpace().equals(defSpace)) continue;
            base = Math.min(base, b.getStart().getOffset());
            end = Math.max(end, b.getEnd().getOffset() + 1);
        }
        if (base == Long.MAX_VALUE || end <= base) throw new IllegalStateException("no initialized memory block");
        Address min = defSpace.getAddress(base);
        long size = end - base;
        File mf = new File(outDir, "metadata.json");
        try (PrintWriter pw = new PrintWriter(mf, "UTF-8")) {
            pw.println("{");
            pw.println("  \"path\": " + q(currentProgram.getExecutablePath()) + ",");
            pw.println("  \"module\": " + q(currentProgram.getName()) + ",");
            pw.println("  \"base\": \"0x" + Long.toHexString(base) + "\",");
            pw.println("  \"size\": \"0x" + Long.toHexString(size) + "\",");
            pw.println("  \"language\": " + q(currentProgram.getLanguageID().toString()) + ",");
            pw.println("  \"compiler\": " + q(currentProgram.getCompilerSpec().getCompilerSpecID().toString()));
            pw.println("}");
        }

        // ---- functions ----
        List<Function> funcs = new ArrayList<Function>();
        FunctionIterator fit = currentProgram.getFunctionManager().getFunctions(true);
        while (fit.hasNext()) {
            Function f = fit.next();
            funcs.add(f);
            funcByAddr.put(f.getEntryPoint().getOffset(), f);
        }
        File ff = new File(outDir, "functions.json");
        try (PrintWriter pw = new PrintWriter(ff, "UTF-8")) {
            pw.print("[");
            for (int i = 0; i < funcs.size(); i++) {
                if (i > 0) pw.print(",");
                pw.print(fnJson(funcs.get(i)));
            }
            pw.println("]");
        }

        // ---- strings ----
        List<String> strAddrs = new ArrayList<String>();
        List<String> strVals = new ArrayList<String>();
        Set<String> stringAddrSet = new LinkedHashSet<String>();
        DataIterator dit = currentProgram.getListing().getDefinedData(true);
        int guard = 0;
        while (dit.hasNext() && guard++ < 400000) {
            Data d = dit.next();
            if (!d.hasStringValue()) continue;
            String s;
            try { s = d.getValue().toString(); } catch (Exception ex) { continue; }
            if (s == null) continue;
            String a = hex(d.getAddress());
            stringAddrSet.add(a);
            strAddrs.add(a);
            strVals.add(s);
        }
        File sf = new File(outDir, "strings.json");
        try (PrintWriter pw = new PrintWriter(sf, "UTF-8")) {
            pw.print("[");
            for (int i = 0; i < strAddrs.size(); i++) {
                if (i > 0) pw.print(",");
                pw.print("{\"address\":\"" + strAddrs.get(i) + "\",\"length\":" + strVals.get(i).length()
                        + ",\"string\":" + q(strVals.get(i)) + "}");
            }
            pw.println("]");
        }
        println("DUMP functions=" + funcs.size() + " strings=" + strAddrs.size() + " base=0x" + Long.toHexString(base)
                + " size=0x" + Long.toHexString(size));

        // ---- xrefs targets: function entries + strings + code reference destinations ----
        Set<Long> targets = new LinkedHashSet<Long>();
        for (Function f : funcs) targets.add(f.getEntryPoint().getOffset());
        for (String a : stringAddrSet) {
            try { targets.add(Long.parseLong(a.substring(2), 16)); } catch (Exception ignored) {}
        }
        InstructionIterator iit = currentProgram.getListing().getInstructions(true);
        while (iit.hasNext()) {
            Instruction ins = iit.next();
            for (Reference r : ins.getReferencesFrom()) {
                Address t = r.getToAddress();
                if (t != null && t.getAddressSpace().equals(min.getAddressSpace())) targets.add(t.getOffset());
            }
        }
        ReferenceManager rm = currentProgram.getReferenceManager();
        File xf = new File(outDir, "xrefs.json");
        try (PrintWriter pw = new PrintWriter(xf, "UTF-8")) {
            pw.print("{");
            boolean firstTarget = true;
            for (Long t : targets) {
                Address ta = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(t);
                List<String> refs = new ArrayList<String>();
                Set<String> seen = new HashSet<String>();
                for (Reference r : rm.getReferencesTo(ta)) {
                    Address from = r.getFromAddress();
                    if (from == null) continue;
                    Function cf = containing(from.getOffset());
                    boolean isData = r.getReferenceType().isData();
                    String key = hex(from) + "|" + (isData ? "data" : "code") + "|" + (cf == null ? "" : cf.getEntryPoint().toString());
                    if (!seen.add(key)) continue;
                    refs.add("{\"address\":\"" + hex(from) + "\",\"type\":\"" + (isData ? "data" : "code")
                            + "\",\"function\":" + fnJson(cf) + "}");
                }
                String targetKey = hex(ta);
                if (refs.isEmpty()) continue;
                if (!firstTarget) pw.print(",");
                firstTarget = false;
                pw.print(q(targetKey) + ":[" + String.join(",", refs) + "]");
            }
            pw.println("}");
        }
        println("DUMP xrefs_targets=" + targets.size());

        // ---- memory image ----
        File bf = new File(outDir, "memory.bin");
        try (FileOutputStream fos = new FileOutputStream(bf)) {
            byte[] buf = new byte[8192];
            long cursor = base;
            long dumpEnd = base + size;
            while (cursor < dumpEnd) {
                int len = (int)Math.min(buf.length, dumpEnd - cursor);
                Address a = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(cursor);
                try { mem.getBytes(a, buf, 0, len); } catch (Exception ex) { java.util.Arrays.fill(buf, 0, len, (byte)0); }
                fos.write(buf, 0, len);
                cursor += len;
            }
        }
        println("DUMP memory_bytes=" + size + " out=" + outDir.getAbsolutePath());
    }
}
