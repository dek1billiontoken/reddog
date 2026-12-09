import java.sql.*;
import org.owasp.esapi.ESAPI;
import org.springframework.web.bind.annotation.*;
import javax.servlet.http.*;

@RestController
public class SafeInvoiceController {
    private Connection conn;

    @GetMapping("/invoice")
    public void getInvoice(@RequestParam("id") String invoiceId, HttpServletResponse resp) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM invoices WHERE id = ?");
        ps.setString(1, invoiceId);
        ps.executeQuery();
        resp.getWriter().println("Invoice: " + ESAPI.encoder().encodeForHTML(invoiceId));
    }
}
