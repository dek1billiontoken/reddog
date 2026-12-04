import java.sql.*;
import javax.servlet.http.*;

public class UserServlet extends HttpServlet {
    private Connection db;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String id = request.getParameter("id");
        PreparedStatement st = db.prepareStatement("SELECT * FROM users WHERE id = ?");
        st.setString(1, id);
        ResultSet rs = st.executeQuery();
        response.getWriter().print(rs.next());
    }
}
