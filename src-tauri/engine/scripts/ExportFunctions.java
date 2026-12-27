// Exporta o pseudocódigo do programa aberto, uma função por linha (JSON).
// Argumentos: arquivo de saída, máximo de funções, segundos por função, "todas" ou lista de deslocamentos.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

public class ExportFunctions extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        int limit = Integer.parseInt(args[1]);
        int seconds = Integer.parseInt(args[2]);
        Address base = currentProgram.getImageBase();
        List<Function> functions = args[3].equals("todas") ? all(limit) : chosen(base, args[3]);

        DecompInterface decompiler = new DecompInterface();
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("O descompilador do Ghidra não abriu o programa");
        }
        // Acrescenta ao fim: pedidos de uma função só completam o que já existe.
        try (BufferedWriter writer = new BufferedWriter(new OutputStreamWriter(
                new FileOutputStream(new File(args[0]), true), StandardCharsets.UTF_8))) {
            int done = 0;
            for (Function function : functions) {
                if (monitor.isCancelled()) {
                    break;
                }
                write(writer, base, function, decompiler.decompileFunction(function, seconds, monitor));
                done++;
                if (done % 20 == 0 || done == functions.size()) {
                    writer.flush();
                    println("PROGRESSO " + (done * 100 / functions.size()) + "%");
                }
            }
        } finally {
            decompiler.dispose();
        }
    }

    private List<Function> all(int limit) {
        List<Function> list = new ArrayList<>();
        FunctionIterator iterator = currentProgram.getFunctionManager().getFunctions(true);
        while (iterator.hasNext() && list.size() < limit) {
            Function function = iterator.next();
            if (!function.isThunk() && !function.isExternal()) {
                list.add(function);
            }
        }
        return list;
    }

    private List<Function> chosen(Address base, String offsets) {
        List<Function> list = new ArrayList<>();
        for (String text : offsets.split("_")) {
            Address address = base.add(Long.parseLong(text, 16));
            Function function = getFunctionContaining(address);
            if (function == null) {
                disassemble(address);
                function = createFunction(address, null);
            }
            if (function != null) {
                list.add(function);
            }
        }
        return list;
    }

    private void write(BufferedWriter writer, Address base, Function function, DecompileResults result)
            throws Exception {
        boolean ok = result != null && result.decompileCompleted() && result.getDecompiledFunction() != null;
        String code = ok
                ? result.getDecompiledFunction().getC()
                : "// O Ghidra não conseguiu descompilar esta função: "
                        + (result == null ? "sem resposta" : result.getErrorMessage());
        long offset = function.getEntryPoint().subtract(base);
        writer.write("{\"offset\":" + offset + ",\"base\":" + base.getOffset() + ",\"name\":" + quote(function.getName())
                + ",\"code\":" + quote(code.trim()) + "}\n");
    }

    private static String quote(String text) {
        StringBuilder out = new StringBuilder("\"");
        for (char c : text.toCharArray()) {
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> { }
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20 || Character.isSurrogate(c)) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.append('"').toString();
    }
}
