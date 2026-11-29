package catalog;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class ServletCatalogVariants extends HttpServlet {
    public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        java.util.Enumeration<String> headers = request.getHeaders("Referer");
        String value = headers.nextElement();
        response.getWriter().printf("Header: %s", value);
    }

    public void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        java.util.Enumeration<String> names = request.getParameterNames();
        String name = names.nextElement();
        String safe = org.owasp.esapi.ESAPI.encoder().encodeForHTML(name);
        response.getWriter().printf("Name: %s", safe);
    }

    public void doPut(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String value = request.getParameter("path");
        String[] environment = {"PATH=" + value};
        Runtime.getRuntime().exec(new String[]{"tool"}, environment);
    }
}
