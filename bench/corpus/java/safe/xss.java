import javax.servlet.http.*;
import org.owasp.encoder.Encode;

public class SearchServlet extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String q = request.getParameter("q");
        response.getWriter().write("<h1>Results for " + Encode.forHtml(q) + "</h1>");
    }
}
