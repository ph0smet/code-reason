import java.util.ArrayList;
import java.util.List;
class CommandBox { String command; }
class SharedCommand {
    static void sink(String command) { }
    static void alias(String input) {
        CommandBox request = new CommandBox();
        CommandBox same = request;
        same.command = input;
        sink(request.command);
    }
    static void separate(String input) {
        CommandBox request = new CommandBox();
        CommandBox other = new CommandBox();
        other.command = input;
        request.command = "fixed";
        sink(request.command);
    }
    static void listAlias(String input) {
        List<String> commands = new ArrayList<>();
        List<String> same = commands;
        same.add(input);
        sink(commands.get(0));
    }
    static void listOverwrite(String input) {
        List<String> commands = new ArrayList<>();
        commands.add(input);
        List<String> same = commands;
        same.set(0, "fixed");
        sink(commands.get(0));
    }
}
