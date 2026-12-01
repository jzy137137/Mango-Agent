// Export bounded, function-local SSA P-code for evidence review.
import java.util.Iterator;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighParam;
import ghidra.program.model.pcode.PcodeBlockBasic;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.pcode.VarnodeAST;

public class FunctionFlows extends GhidraScript {
    private static final int OP_LIMIT = 768;
    private static final int DECOMPILE_SECONDS = 4;

    private String q(String text) {
        return "\"" + text.replace("\\", "\\\\").replace("\"", "\\\"")
            .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t") + "\"";
    }

    private String node(Varnode value) {
        if (value == null) return "null";
        if (value.isConstant()) return "{\"kind\":\"constant\"}";
        if (value.isInput() && value.getHigh() instanceof HighParam param && param.getSlot() >= 0) {
            return "{\"kind\":\"parameter\",\"slot\":" + param.getSlot() + "}";
        }
        if (value instanceof VarnodeAST ast) {
            return "{\"kind\":\"value\",\"id\":" + ast.getUniqueId() + "}";
        }
        return "{\"kind\":\"unknown\"}";
    }

    private String operation(PcodeOp op) {
        StringBuilder inputs = new StringBuilder("[");
        for (int i = 0; i < op.getNumInputs(); i++) {
            if (i > 0) inputs.append(',');
            inputs.append(node(op.getInput(i)));
        }
        return "{\"address\":" + q(op.getSeqnum().getTarget().toString())
            + ",\"opcode\":" + q(op.getMnemonic()) + ",\"inputs\":" + inputs.append(']')
            + ",\"output\":" + node(op.getOutput()) + "}";
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        int limit = args.length == 0 ? 500 : Integer.parseInt(args[0]);
        if (limit < 1) throw new IllegalArgumentException("Function budget must be positive");
        DecompInterface decompiler = new DecompInterface();
        int enumerated = 0;
        int analyzed = 0;
        try {
            decompiler.toggleCCode(false);
            decompiler.toggleSyntaxTree(true);
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("Cannot open program in decompiler");
            }
            FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
            while (functions.hasNext()) {
                monitor.checkCancelled();
                Function function = functions.next();
                enumerated++;
                if (analyzed >= limit) continue;
                DecompileResults result = decompiler.decompileFunction(function, DECOMPILE_SECONDS, monitor);
                monitor.checkCancelled();
                HighFunction high = result == null || !result.decompileCompleted() ? null : result.getHighFunction();
                StringBuilder ops = new StringBuilder("[");
                int count = 0;
                boolean truncated = false;
                if (high != null) {
                    blocks: for (PcodeBlockBasic block : high.getBasicBlocks()) {
                        Iterator<PcodeOp> iterator = block.getIterator();
                        while (iterator.hasNext()) {
                            if (count == OP_LIMIT) {
                                truncated = true;
                                break blocks;
                            }
                            if (count++ > 0) ops.append(',');
                            ops.append(operation(iterator.next()));
                        }
                    }
                }
                println("FLOW {\"entry\":" + q(function.getEntryPoint().toString())
                        + ",\"name\":" + q(function.getName()) + ",\"ir\":\"high_pcode\""
                        + ",\"decompiled\":" + (high != null) + ",\"truncated\":" + truncated
                        + ",\"pcode\":" + ops.append(']') + "}");
                analyzed++;
            }
            println("FLOW_SUMMARY {\"enumerated\":" + enumerated + ",\"analyzed\":" + analyzed
                    + ",\"limit\":" + limit + "}");
        } finally {
            decompiler.dispose();
        }
    }
}
