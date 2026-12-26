package cli

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode"

	"github.com/justcompile/vartio/pkg/engine"
)

func Analyze(filePath string) error {
	return AnalyzeWithOptions(filePath, AuditOptions{
		RatePerGB: defaultRatePerGB,
	})
}

func AnalyzeWithOptions(filePath string, opts AuditOptions) error {
	if filePath == "" {
		return errors.New("file path is required (use --file, or --file - for stdin)")
	}
	if _, _, _, err := ResolvePricing(opts); err != nil {
		return err
	}

	agg := NewAuditAggregator(opts)
	add := func(ev map[string]any) {
		engine.DropExportMetadata(ev)
		agg.Add(ev)
	}

	if filePath == "-" {
		if err := streamLogsFromReader(os.Stdin, add); err != nil {
			return err
		}
		return finishAuditReport(agg.Report(), opts)
	}

	fileInfo, err := os.Stat(filePath)
	if err != nil {
		return err
	}
	if fileInfo.IsDir() {
		return fmt.Errorf("%s is a directory, expected a JSON or NDJSON file", filePath)
	}

	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()

	if err := streamLogsFromReader(f, add); err != nil {
		return err
	}

	return finishAuditReport(agg.Report(), opts)
}

// streamLogsFromReader streams JSON arrays or NDJSON/JSONL (plain or gzipped) in constant memory.
func streamLogsFromReader(r io.Reader, onEvent func(map[string]any)) error {
	br := bufio.NewReaderSize(r, 64*1024)

	// Detect gzip magic header (0x1f, 0x8b) transparently
	if magic, err := br.Peek(2); err == nil && len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return fmt.Errorf("open gzip stream: %w", err)
		}
		defer gz.Close()
		br = bufio.NewReaderSize(gz, 64*1024)
	}

	firstByte, err := peekFirstNonSpace(br)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}

	dec := json.NewDecoder(br)
	if firstByte == '[' {
		// Consume opening '['
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("decode JSON array start: %w", err)
		}
		if delim, ok := tok.(json.Delim); !ok || delim != '[' {
			return fmt.Errorf("expected '[', got %v", tok)
		}
		for dec.More() {
			ev, err := engine.DecodeNextEvent(dec)
			if err != nil {
				return fmt.Errorf("decode JSON array element: %w", err)
			}
			onEvent(ev)
		}
		// Consume closing ']'
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("decode JSON array end: %w", err)
		}
		return nil
	}

	// Stream sequence of JSON objects / NDJSON / JSONL
	for {
		ev, err := engine.DecodeNextEvent(dec)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("decode JSON/NDJSON stream: %w", err)
		}
		onEvent(ev)
	}
}

func peekFirstNonSpace(br *bufio.Reader) (byte, error) {
	for {
		b, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		if !unicode.IsSpace(rune(b)) {
			if err := br.UnreadByte(); err != nil {
				return 0, err
			}
			return b, nil
		}
	}
}

// loadJson loads all events from a file into memory (retained for tests and callers).
func loadJson(filePath string) ([]map[string]any, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var events []map[string]any
	if err := streamLogsFromReader(f, func(ev map[string]any) {
		events = append(events, ev)
	}); err != nil {
		return nil, err
	}
	return events, nil
}
