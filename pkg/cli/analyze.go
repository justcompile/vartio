package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

func Analyze(filePath string) error {
	fileInfo, err := os.Stat(filePath)

	if err != nil {
		return errors.New(err.Error())
	}

	sampleLogs, err := loadJson(fileInfo.Name())
	if err != nil {
		return err
	}

	// rows := [][]string{
	// 	{"Chinese", "您好", "你好"},
	// 	{"Japanese", "こんにちは", "やあ"},
	// 	{"Arabic", "أهلين", "أهلا"},
	// 	{"Russian", "Здравствуйте", "Привет"},
	// 	{"Spanish", "Hola", "¿Qué tal?"},
	// }

	// RenderTable(rows)

	for i, logEvent := range sampleLogs {
		keep, cleaned := ProcessLogEvent(logEvent)
		if !keep {
			fmt.Printf("Event %d: DROPPED (Noisy health check)\n\n", i+1)
			continue
		}
		fmt.Printf("Event %d: KEPT & SCRUBBED -> %+v\n\n", i+1, cleaned)
	}

	return nil
}

func loadJson(filePath string) ([]map[string]string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}

	defer f.Close()

	var data []map[string]string

	if err := json.NewDecoder(f).Decode(&data); err != nil {
		return nil, err
	}

	return data, nil
}
