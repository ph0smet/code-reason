package catalog;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class ConstantSwitchSummaryCases extends HttpServlet {
    public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("command");
        String guess = "ABC";
        char selected = guess.charAt(1);
        String command;
        switch (selected) {
            case 'A': command = input; break;
            case 'B': command = "safe"; break;
            case 'C': command = input; break;
            default: command = "safe"; break;
        }
        Runtime.getRuntime().exec(command);
    }

    public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String input = request.getParameter("command");
        String guess = "ABC";
        char selected = guess.charAt(2);
        String command;
        switch (selected) {
            case 'A': command = input; break;
            case 'B': command = "safe"; break;
            case 'C':
            case 'D': command = input; break;
            default: command = "safe"; break;
        }
        Runtime.getRuntime().exec(command);
    }
}
