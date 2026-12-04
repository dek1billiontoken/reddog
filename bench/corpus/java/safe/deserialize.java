import com.fasterxml.jackson.databind.ObjectMapper;
import javax.servlet.http.*;

public class StateServlet extends HttpServlet {
    private static final ObjectMapper JSON = new ObjectMapper();

    record Session(String user) {}

    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String state = request.getParameter("state");
        Session session = JSON.readValue(state, Session.class);
        response.getWriter().print(session.user().length());
    }
}
