package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/simonfrey/jsonl"
)

func Analyze(filePath string) error {
	return AnalyzeWithOptions(filePath, AuditOptions{
		RatePerGB: defaultRatePerGB,
	})
}

func AnalyzeWithOptions(filePath string, opts AuditOptions) error {
	if filePath == "" {
		return errors.New("file path is required (use --file)")
	}

	fileInfo, err := os.Stat(filePath)
	if err != nil {
		return err
	}
	if fileInfo.IsDir() {
		return fmt.Errorf("%s is a directory, expected a JSON or NDJSON file", filePath)
	}

	sampleLogs, err := loadJson(filePath)
	if err != nil {
		return err
	}

	report := BuildAuditReport(sampleLogs, opts)
	return finishAuditReport(report, opts.ExportConfigPath)
}

func loadJson(filePath string) ([]map[string]any, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var data []map[string]any
	if err := json.NewDecoder(f).Decode(&data); err == nil {
		return data, nil
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}

	lines := make([]map[string]any, 0)
	reader := jsonl.NewReader(f)

	if err := reader.ReadLines(func(raw []byte) error {
		var d map[string]any
		if err := json.Unmarshal(raw, &d); err != nil {
			return err
		}
		lines = append(lines, d)
		return nil
	}); err != nil {
		return nil, err
	}

	return lines, nil
}
