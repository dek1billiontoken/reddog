import java.io.*;
import java.util.Base64;
import javax.servlet.http.*;

public class StateServlet extends HttpServlet {
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String state = request.getParameter("state");
        ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(state)));
        Object session = in.readObject();
        response.getWriter().print(session.hashCode());
    }
}
