import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.data.*;

public class query_farproc extends GhidraScript {
    @Override
    public void run() throws Exception {
        Program prog = currentProgram;
        DataTypeManager dtm = prog.getDataTypeManager();
        
        // Search for FARPROC
        DataType farproc = null;
        java.util.Iterator<DataType> iter = dtm.getAllDataTypes();
        while (iter.hasNext()) {
            DataType dt = iter.next();
            if (dt.getName().equals("FARPROC")) {
                farproc = dt;
                break;
            }
        }
        
        if (farproc == null) {
            println("FARPROC not found");
            return;
        }
        
        println("FARPROC found: " + farproc.getClass().getName());
        println("Display name: " + farproc.getDisplayName());
        println("Description: " + farproc.getDescription());
        
        if (farproc instanceof FunctionDefinition) {
            FunctionDefinition fdef = (FunctionDefinition) farproc;
            println("Return type: " + fdef.getReturnType());
            println("Calling convention: " + fdef.getCallingConventionName());
            println("Num params: " + fdef.getArguments().length);
            println("Is varargs: " + fdef.hasVarArgs());
            
            for (ParameterDefinition param : fdef.getArguments()) {
                println("  Param: " + param.getName() + " : " + param.getDataType());
            }
        }
    }
}
