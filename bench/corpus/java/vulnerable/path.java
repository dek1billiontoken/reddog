import java.io.*;
import java.nio.file.*;
import javax.servlet.http.*;

public class FileServlet extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        File file = new File("/srv/uploads/" + name);
        Files.copy(file.toPath(), response.getOutputStream());
    }
}
