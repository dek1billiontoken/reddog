import java.sql.*;
import javax.servlet.http.*;

public class UserServlet extends HttpServlet {
    private Connection db;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String id = request.getParameter("id");
        Statement st = db.createStatement();
        ResultSet rs = st.executeQuery("SELECT * FROM users WHERE id = '" + id + "'");
        response.getWriter().print(rs.next());
    }
}
