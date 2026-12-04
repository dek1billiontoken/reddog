import java.util.Map;
import javax.servlet.http.*;

public class LoginDoneServlet extends HttpServlet {
    private static final Map<String, String> PAGES = Map.of("home", "/", "account", "/account");

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = PAGES.getOrDefault(request.getParameter("next"), "/");
        response.sendRedirect(next);
    }
}
