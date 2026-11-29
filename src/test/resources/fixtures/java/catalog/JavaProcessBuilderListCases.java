package catalog;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class JavaProcessBuilderListCases extends HttpServlet {
    public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("command");
        java.util.List<String> arguments = new java.util.ArrayList<String>();
        arguments.add("sh");
        arguments.add("-c");
        arguments.add(input);
        new ProcessBuilder(arguments).start();
    }

    public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("command");
        java.util.List<String> arguments = new java.util.ArrayList<String>();
        arguments.add(input);
        arguments.clear();
        arguments.add("safe");
        new ProcessBuilder(arguments).start();
    }
}
