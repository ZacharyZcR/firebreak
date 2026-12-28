package community

import (
	_ "embed"
	"net/http"
	"strings"
)

// Standalone web profiles are static documents. Never expose the host
// environment, evaluate PHP, or echo request data in a simulated response.
var (
	//go:embed traps/spring.html
	springDocument string
	//go:embed traps/php.html
	phpDocument string
)

func applyWebPage(page string, c *trapCapture, r *trapResult) {
	var body string
	var code int
	switch page {
	case "spring":
		c.Name, code, body = "Spring Whitelabel", http.StatusNotFound, springDocument
	case "php":
		c.Name, code, body = "PHP Info", http.StatusOK, phpDocument
	default:
		return
	}
	for i := range r.Reports {
		r.Reports[i].Notes = strings.ReplaceAll(strings.ReplaceAll(r.Reports[i].Notes, "访问文档入口", "访问 "+c.Name), "文档入口", c.Name+" ")
	}
	// Retain the router's method restrictions, reports and ban decisions.
	if r.Code == http.StatusOK && (c.Method == "GET" || c.Method == "HEAD") {
		r.Code, r.MIME, r.Reply = code, "text/html; charset=utf-8", body
	}
}
