import javax.servlet.http.*;

public class PingServlet extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String host = request.getParameter("host");
        Process p = Runtime.getRuntime().exec("sh -c 'ping -c 1 " + host + "'");
        response.setStatus(p.waitFor() == 0 ? 200 : 502);
    }
}
