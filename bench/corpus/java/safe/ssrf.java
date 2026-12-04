import java.io.*;
import java.net.*;
import java.util.Map;
import javax.servlet.http.*;

public class PreviewServlet extends HttpServlet {
    private static final Map<String, String> FEEDS = Map.of("news", "https://feeds.example.com/news.xml");

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String target = FEEDS.get(request.getParameter("feed"));
        if (target == null) {
            response.setStatus(404);
            return;
        }
        InputStream in = new URL(target).openStream();
        in.transferTo(response.getOutputStream());
    }
}
