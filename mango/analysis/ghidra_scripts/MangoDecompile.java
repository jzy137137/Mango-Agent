import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

import java.io.PrintWriter;

/**
 * Generic Mango Ghidra headless decompiler.
 *
 * Script arguments: <output-file> <address> [<address> ...]
 * The output is a simple line-oriented record stream consumed by
 * mango.analysis.ghidra_backend.  This script intentionally knows nothing
 * about a particular firmware or vendor.
 */
public class MangoDecompile extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            println("usage: MangoDecompile.java <output-file> <address> [<address> ...]");
            return;
        }
        String outputPath = args[0];
        PrintWriter out = new PrintWriter(outputPath, "UTF-8");
        out.println("MANGO_GHIDRA_VERSION 1");
        out.println("PROGRAM " + currentProgram.getName());
        out.println("LANGUAGE " + currentProgram.getLanguageID());
        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        decompiler.setSimplificationStyle("decompile");
        if (!decompiler.openProgram(currentProgram)) {
            out.println("OPEN_FAILED " + decompiler.getLastMessage());
        }
        for (int i = 1; i < args.length; i++) {
            String requested = args[i];
            out.println("TARGET_BEGIN " + requested);
            try {
                Address address = toAddr(requested);
                Function function = getFunctionContaining(address);
                if (function == null) {
                    disassemble(address);
                    function = createFunction(address, null);
                }
                if (function == null) {
                    out.println("STATUS no_function");
                    out.println("ERROR no function containing " + requested);
                } else {
                    out.println("NAME " + function.getName());
                    out.println("ENTRY " + function.getEntryPoint());
                    DecompileResults result = decompiler.decompileFunction(function, 120, monitor);
                    if (result == null) {
                        out.println("STATUS error");
                        out.println("ERROR decompiler returned no result");
                    } else if (!result.decompileCompleted()) {
                        out.println("STATUS error");
                        out.println("ERROR " + result.getErrorMessage());
                    } else if (result.getDecompiledFunction() == null) {
                        out.println("STATUS error");
                        out.println("ERROR no decompiled function");
                    } else {
                        out.println("STATUS ok");
                        out.println("CODE_BEGIN");
                        out.println(result.getDecompiledFunction().getC());
                        out.println("CODE_END");
                    }
                }
            } catch (Throwable error) {
                out.println("STATUS error");
                out.println("ERROR " + error.toString());
            }
            out.println("TARGET_END " + requested);
        }
        decompiler.dispose();
        out.close();
        println("MangoDecompile wrote " + outputPath);
    }
}
