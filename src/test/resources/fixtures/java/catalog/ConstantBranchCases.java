package catalog;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class ConstantBranchCases extends HttpServlet {
    public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("input");
        int num = 106;
        String command = (7 * 18) + num > 200 ? "echo safe" : input;
        Runtime.getRuntime().exec(command);
    }

    public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("input");
        int num = 86;
        String command;
        if ((7 * 42) - num > 200) command = "echo safe";
        else command = input;
        Runtime.getRuntime().exec(command);
    }

    public void doPut(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("input");
        if (request.getHeader("flag") != null) Runtime.getRuntime().exec(input);
    }

    public void doDelete(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("input");
        int num = 86;
        String command = (7 * 42) - num > 400 ? "echo safe" : input;
        Runtime.getRuntime().exec(command);
    }

    public void doPatch(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("input");
        int threshold = 10;
        threshold = 0;
        String command = threshold > 5 ? "echo safe" : input;
        Runtime.getRuntime().exec(command);
    }
}
