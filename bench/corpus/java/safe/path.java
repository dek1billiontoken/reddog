import java.nio.file.*;
import javax.servlet.http.*;

public class FileServlet extends HttpServlet {
    private static final Path ROOT = Paths.get("/srv/uploads").toAbsolutePath().normalize();

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        Path target = ROOT.resolve(name).normalize();
        if (!target.startsWith(ROOT)) {
            response.setStatus(400);
            return;
        }
        Files.copy(target, response.getOutputStream());
    }
}
