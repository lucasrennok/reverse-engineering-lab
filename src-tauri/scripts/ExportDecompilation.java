// Export a bounded pseudocode listing from the current Ghidra program.
// This script is run by analyzeHeadless after Ghidra's normal analysis pass.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;

public class ExportDecompilation extends GhidraScript {
    private static final int MAX_FUNCTIONS = 100;
    private static final int MAX_FUNCTION_CHARS = 12000;
    private static final int MAX_OUTPUT_BYTES = 900000;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("Expected one output path");
        }

        DecompInterface decompiler = new DecompInterface();
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("Ghidra could not initialize the decompiler");
        }

        File output = new File(args[0]);
        int emitted = 0;
        int bytesWritten = 0;
        try (BufferedWriter writer = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(output), StandardCharsets.UTF_8))) {
            writer.write("Program: " + currentProgram.getName() + "\n");
            writer.write("Functions exported: up to " + MAX_FUNCTIONS + "\n\n");
            FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
            while (functions.hasNext() && emitted < MAX_FUNCTIONS && !monitor.isCancelled()) {
                Function function = functions.next();
                DecompileResults result = decompiler.decompileFunction(function, 30, monitor);
                String pseudocode;
                if (result != null && result.decompileCompleted()
                        && result.getDecompiledFunction() != null) {
                    pseudocode = result.getDecompiledFunction().getC();
                } else {
                    pseudocode = "// Decompilation unavailable: "
                            + (result == null ? "no result" : result.getErrorMessage());
                }
                if (pseudocode.length() > MAX_FUNCTION_CHARS) {
                    pseudocode = pseudocode.substring(0, MAX_FUNCTION_CHARS)
                            + "\n// Function output truncated.\n";
                }
                String section = "## " + function.getName() + " @ " + function.getEntryPoint()
                        + "\n" + pseudocode + "\n\n";
                int sectionBytes = section.getBytes(StandardCharsets.UTF_8).length;
                if (bytesWritten + sectionBytes > MAX_OUTPUT_BYTES) {
                    writer.write("\n// Overall output limit reached.\n");
                    break;
                }
                writer.write(section);
                bytesWritten += sectionBytes;
                emitted++;
            }
            writer.write("\nExported functions: " + emitted + "\n");
        } finally {
            decompiler.dispose();
        }
    }
}
