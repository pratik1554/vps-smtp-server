package dmarc

import (
	"archive/zip"
	"bytes"
	"testing"
)

const sampleXML = `<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata>
    <org_name>remote.test</org_name>
    <email>noreply@remote.test</email>
    <report_id>zip-1</report_id>
    <date_range><begin>1700000000</begin><end>1700086400</end></date_range>
  </report_metadata>
  <record><row><source_ip>203.0.113.9</source_ip><count>1</count>
  <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>
  <identifiers><header_from>example.com</header_from></identifiers></record>
</feedback>`

func TestParsePlainXML(t *testing.T) {
	rep, err := Parse([]byte(sampleXML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if rep.OrgName != "remote.test" || rep.Records != 1 {
		t.Errorf("unexpected report: %+v", rep)
	}
}

func TestParseZipArchive(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	// A non-XML entry first: the parser must skip it, not fail on it.
	w, err := zw.Create("README.txt")
	if err != nil {
		t.Fatalf("create readme: %v", err)
	}
	if _, err := w.Write([]byte("see attached report")); err != nil {
		t.Fatalf("write readme: %v", err)
	}
	w, err = zw.Create("remote.test!example.com!1700000000!1700086400.xml")
	if err != nil {
		t.Fatalf("create report: %v", err)
	}
	if _, err := w.Write([]byte(sampleXML)); err != nil {
		t.Fatalf("write report: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}

	rep, err := Parse(buf.Bytes())
	if err != nil {
		t.Fatalf("parse zip: %v", err)
	}
	if rep.OrgName != "remote.test" || rep.ReportID != "zip-1" || rep.Records != 1 {
		t.Errorf("unexpected report from zip: %+v", rep)
	}
}

func TestParseZipWithoutReport(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("only.txt")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := w.Write([]byte("nothing here")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}

	if _, err := Parse(buf.Bytes()); err == nil {
		t.Error("expected an error for a zip without a DMARC report")
	}
}
