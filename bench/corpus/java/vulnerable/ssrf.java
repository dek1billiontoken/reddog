import java.io.*;
import java.net.*;
import javax.servlet.http.*;

public class PreviewServlet extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String url = request.getParameter("url");
        InputStream in = new URL(url).openStream();
        in.transferTo(response.getOutputStream());
    }
}
