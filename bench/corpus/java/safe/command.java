import java.util.regex.Pattern;
import javax.servlet.http.*;

public class PingServlet extends HttpServlet {
    private static final Pattern HOST = Pattern.compile("^[a-z0-9.-]{1,253}$", Pattern.CASE_INSENSITIVE);

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String host = request.getParameter("host");
        if (host == null || !HOST.matcher(host).matches()) {
            response.setStatus(400);
            return;
        }
        Process p = new ProcessBuilder("ping", "-c", "1", "--", host).start();
        response.setStatus(p.waitFor() == 0 ? 200 : 502);
    }
}
