import java.sql.*;
import org.springframework.web.bind.annotation.*;
import javax.servlet.http.*;

@RestController
public class InvoiceController {
    private Connection conn;

    @GetMapping("/invoice")
    public void getInvoice(@RequestParam("id") String invoiceId, HttpServletResponse resp) throws Exception {
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM invoices WHERE id = '" + invoiceId + "'");
        resp.getWriter().println("Invoice: " + invoiceId);
    }

    @PostMapping("/diag")
    public void diag(@RequestParam String target) throws Exception {
        Runtime.getRuntime().exec("sh -c traceroute " + target);
    }
}
