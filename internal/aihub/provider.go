package aihub

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yaklang/yaklang/common/ai/aid/aicommon"
	"github.com/yaklang/yaklang/common/ai/aid/aiprojection"
	"github.com/yaklang/yaklang/common/ai/aispec"
	"github.com/yaklang/yaklang/common/utils/bufpipe"
)

const MaxTaskSteps = 100

type streamHooks struct {
	onHeaders   func([]byte)
	onContent   func(string) error
	onReason    func(string) error
	onToolCalls func([]*aispec.ToolCall)
	onToolArgs  func(string)
	onFinish    func(string, []byte)
	onUsage     func(*aispec.ChatUsage)
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func (s Store) httpClientFor(p Profile) *http.Client {
	if s.ModelTransport != nil {
		return &http.Client{Transport: s.ModelTransport, CheckRedirect: noRedirect}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if p.Proxy != "" {
		if proxy, err := url.Parse(p.Proxy); err == nil {
			transport.Proxy = http.ProxyURL(proxy)
		}
	}
	return &http.Client{Transport: transport, CheckRedirect: noRedirect}
}

func closeTransportIfOwned(s Store, client *http.Client) {
	if s.ModelTransport != nil || client == nil {
		return
	}
	if tr, ok := client.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}

func imageURLString(v any) string {
	switch m := v.(type) {
	case map[string]string:
		return m["url"]
	case map[string]any:
		u, _ := m["url"].(string)
		return u
	}
	return ""
}

func responsesInputMessages(msgs []aispec.ChatDetail) []map[string]any {
	out := make([]map[string]any, 0, len(msgs))
	for _, m := range msgs {
		var content any = m.Content
		switch parts := m.Content.(type) {
		case []aispec.ChatContent:
			items := make([]map[string]string, 0, len(parts))
			for _, part := range parts {
				switch part.Type {
				case "image_url":
					if u := imageURLString(part.ImageUrl); u != "" {
						items = append(items, map[string]string{"type": "input_image", "image_url": u})
					}
				default:
					items = append(items, map[string]string{"type": "input_text", "text": part.Text})
				}
			}
			content = items
		case []*aispec.ChatContent:
			items := make([]map[string]string, 0, len(parts))
			for _, part := range parts {
				if part == nil {
					continue
				}
				switch part.Type {
				case "image_url":
					if u := imageURLString(part.ImageUrl); u != "" {
						items = append(items, map[string]string{"type": "input_image", "image_url": u})
					}
				default:
					items = append(items, map[string]string{"type": "input_text", "text": part.Text})
				}
			}
			content = items
		}
		item := map[string]any{"role": m.Role, "content": content}
		if m.Name != "" {
			item["name"] = m.Name
		}
		if m.ToolCallID != "" {
			item["tool_call_id"] = m.ToolCallID
		}
		out = append(out, item)
	}
	return out
}

func flattenTextParts(msgs []aispec.ChatDetail, preserveCacheControl bool) []aispec.ChatDetail {
	out := make([]aispec.ChatDetail, len(msgs))
	copy(out, msgs)
	for i := range out {
		switch parts := out[i].Content.(type) {
		case []*aispec.ChatContent:
			hasCache := preserveCacheControl && slices.ContainsFunc(parts, func(p *aispec.ChatContent) bool { return p != nil && p.CacheControl != nil })
			if !hasCache && len(parts) > 0 && !slices.ContainsFunc(parts, func(p *aispec.ChatContent) bool { return p == nil || p.Type != "text" }) {
				var sb strings.Builder
				for _, p := range parts {
					sb.WriteString(p.Text)
				}
				out[i].Content = sb.String()
			}
		case []aispec.ChatContent:
			hasCache := preserveCacheControl && slices.ContainsFunc(parts, func(p aispec.ChatContent) bool { return p.CacheControl != nil })
			if !hasCache && len(parts) > 0 && !slices.ContainsFunc(parts, func(p aispec.ChatContent) bool { return p.Type != "text" }) {
				var sb strings.Builder
				for _, p := range parts {
					sb.WriteString(p.Text)
				}
				out[i].Content = sb.String()
			}
		}
	}
	return out
}

func (s Store) executeProfile(
	ctx context.Context,
	p Profile,
	key string,
	msgs []aispec.ChatDetail,
	tools []aispec.Tool,
	toolChoice any,
	stream bool,
	draft bool,
	hooks streamHooks,
) (Result, error) {
	res := Result{Model: p.Model}
	if len(msgs) == 0 {
		return res, invalid("缺少问题")
	}

	path := "/chat/completions"
	textField := "messages"
	body := map[string]any{"model": p.Model, "stream": stream}
	if p.UseTemperature || p.Temperature > 0 {
		body["temperature"] = p.Temperature
	}

	if p.APIType == "responses" {
		path = "/responses"
		textField = "input"
		body["max_output_tokens"] = p.MaxTokens
		if p.ThinkingLevel != "" && p.ThinkingLevel != "none" {
			body["reasoning"] = map[string]string{"effort": p.ThinkingLevel}
		}
	} else {
		if p.ThinkingLevel != "" && p.ThinkingLevel != "none" {
			body["reasoning_effort"] = p.ThinkingLevel
		}
		if p.Provider == "openai" {
			body["max_completion_tokens"] = p.MaxTokens
		} else {
			body["max_tokens"] = p.MaxTokens
		}
		if stream {
			body["stream_options"] = map[string]bool{"include_usage": true}
		}
	}

	if draft && p.EnableNativeTools && len(tools) == 0 {
		schema := map[string]any{
			"type": "object",
			"properties": map[string]any{
				"content": map[string]any{"type": "string", "description": "Requested draft as JSON text"},
			},
			"required":             []string{"content"},
			"additionalProperties": false,
		}
		desc := map[string]any{"name": "submit_draft", "description": "Return a draft for review", "parameters": schema}
		if p.APIType == "responses" {
			desc["type"] = "function"
			body["tools"] = []any{desc}
			body["tool_choice"] = map[string]string{"type": "function", "name": "submit_draft"}
		} else {
			body["tools"] = []any{map[string]any{"type": "function", "function": desc}}
			body["tool_choice"] = map[string]any{"type": "function", "function": map[string]string{"name": "submit_draft"}}
		}
	} else if len(tools) > 0 {
		if p.APIType == "responses" {
			respTools := make([]map[string]any, 0, len(tools))
			for _, t := range tools {
				respTools = append(respTools, map[string]any{
					"type":        "function",
					"name":        t.Function.Name,
					"description": t.Function.Description,
					"parameters":  t.Function.Parameters,
				})
			}
			body["tools"] = respTools
			if toolChoice != nil {
				body["tool_choice"] = toolChoice
			} else {
				body["tool_choice"] = "auto"
			}
		} else {
			body["tools"] = tools
			if toolChoice != nil {
				body["tool_choice"] = toolChoice
			} else {
				body["tool_choice"] = "auto"
			}
		}
	}

	preserveCC := p.Provider == "aibalance" || p.Provider == "tongyi" || p.Provider == "openrouter"
	cleanMsgs := flattenTextParts(msgs, preserveCC)
	if p.APIType == "responses" {
		body[textField] = responsesInputMessages(cleanMsgs)
	} else {
		body[textField] = cleanMsgs
	}

	data, err := json.Marshal(body)
	if err != nil {
		return res, err
	}

	address := strings.TrimRight(p.BaseURL, "/")
	if !strings.HasSuffix(address, path) {
		address += path
	}

	ctx, cancel := context.WithTimeout(ctx, time.Duration(p.TimeoutMs)*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(data))
	if err != nil {
		return res, errors.New("模型接口地址无效")
	}

	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	req.Header.Set("Content-Type", "application/json")

	client := s.httpClientFor(p)
	defer closeTransportIfOwned(s, client)
	acceptCalls := len(tools) > 0
	return modelResponseEx(client, req, res, hooks, draft && p.EnableNativeTools, acceptCalls)
}

func modelResponseEx(client *http.Client, req *http.Request, res Result, hooks streamHooks, draft, acceptCalls bool) (Result, error) {
	ctx := req.Context()
	var usage Usage
	UpdateUsage(ctx, func(u *Usage) { u.Rounds++ })
	defer func() {
		UpdateUsage(ctx, func(u *Usage) {
			u.Reported += usage.Reported
			u.Tokens += usage.Tokens
			u.CacheReports += usage.CacheReports
			u.CachedInput += usage.CachedInput
			u.MeasuredInput += usage.MeasuredInput
		})
	}()

	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		return res, errors.New("无法连接模型网关")
	}
	defer resp.Body.Close()
	if hooks.onHeaders != nil {
		var hdrBuf bytes.Buffer
		proto := resp.Proto
		if proto == "" {
			proto = "HTTP/1.1"
		}
		status := resp.Status
		if status == "" {
			status = fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
		}
		fmt.Fprintf(&hdrBuf, "%s %s\r\n", proto, status)
		if resp.Header != nil {
			_ = resp.Header.Write(&hdrBuf)
		}
		hdrBuf.WriteString("\r\n")
		hooks.onHeaders(hdrBuf.Bytes())
	}
	if resp.StatusCode/100 != 2 {
		return res, gatewayStatus(resp.StatusCode)
	}

	var answer strings.Builder
	var finishReason string
	var lastRaw []byte

	add := func(delta string) error {
		if delta == "" {
			return nil
		}
		if answer.Len()+len(delta) > maxAnswer {
			return errors.New("模型输出超过长度限制")
		}
		answer.WriteString(delta)
		if hooks.onContent != nil {
			return hooks.onContent(delta)
		}
		return nil
	}

	addReason := func(delta string) error {
		if delta == "" {
			return nil
		}
		if len(res.reason)+len(delta) > maxAnswer {
			return errors.New("推理上下文超过长度限制")
		}
		res.reason += delta
		if hooks.onReason != nil {
			return hooks.onReason(delta)
		}
		return nil
	}

	consume := func(e wireEvent, streaming bool) error {
		e.Usage.merge(&usage)
		e.Response.Usage.merge(&usage)
		res.Tokens = usage.Tokens
		if (len(e.Error) > 0 && string(e.Error) != "null") || e.Type == "error" || e.Type == "response.failed" || e.Type == "response.incomplete" {
			return errors.New("模型未完成响应")
		}

		for _, c := range e.Choices {
			if c.Finish != "" {
				finishReason = c.Finish
			}
			if streaming {
				if err := addReason(c.Delta.Reason); err != nil {
					return err
				}
				if acceptCalls && len(c.Delta.Calls) > 0 {
					for _, call := range c.Delta.Calls {
						if call == nil || call.Index < 0 {
							return errors.New("模型工具调用格式无效")
						}
						if call.Index >= MaxTaskSteps {
							continue
						}
						for len(res.calls) <= call.Index {
							res.calls = append(res.calls, &aispec.ToolCall{Type: "function"})
						}
						dst := res.calls[call.Index]
						dst.ID += call.ID
						dst.Function.Name += call.Function.Name
						dst.Function.Arguments += call.Function.Arguments
						if len(dst.ID) > 160 || len(dst.Function.Name) > 100 || len(dst.Function.Arguments) > 8192 {
							return errors.New("模型工具参数超过长度限制")
						}
					}
					if hooks.onToolArgs != nil {
						for _, call := range c.Delta.Calls {
							if call != nil && call.Function.Arguments != "" {
								hooks.onToolArgs(call.Function.Arguments)
							}
						}
					}
				}
				if err := add(c.Delta.Content); err != nil {
					return err
				}
			} else {
				if err := add(c.Message.Content); err != nil {
					return err
				}
			}
		}
		if e.Type == "response.output_text.delta" {
			return add(e.Delta)
		}
		if e.Type == "response.reasoning_summary_text.delta" || e.Type == "response.reasoning.delta" {
			return addReason(e.Delta)
		}
		if e.Type == "response.completed" && finishReason == "" {
			finishReason = "stop"
		}
		if !streaming && len(e.Choices) == 0 {
			if e.OutputText != "" {
				return add(e.OutputText)
			}
			for _, out := range e.Output {
				for _, v := range out.Content {
					if err := add(v.Text); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}

	if strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		scanner := bufio.NewScanner(io.LimitReader(resp.Body, 2<<20))
		scanner.Buffer(make([]byte, 4096), 256<<10)
		completed := false
		for scanner.Scan() {
			line := scanner.Text()
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			data := strings.TrimSpace(line[5:])
			if data == "[DONE]" {
				completed = true
				break
			}
			var event wireEvent
			if json.Unmarshal([]byte(data), &event) != nil {
				return res, errors.New("模型返回无效的流事件")
			}
			if err := consume(event, true); err != nil {
				return res, err
			}
			if event.Type == "response.completed" || (len(event.Choices) > 0 && event.Choices[0].Finish != "") {
				completed = true
			}
			lastRaw = []byte(data)
		}
		if err = scanner.Err(); err != nil {
			return res, err
		}
		if !completed {
			return res, errors.New("模型响应流提前中断")
		}
		if len(res.calls) > 0 && hooks.onToolCalls != nil {
			hooks.onToolCalls(res.calls)
		}
	} else {
		var event wireEvent
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
		if readErr != nil || len(raw) > 1<<20 {
			return res, errors.New("模型响应过大或读取失败")
		}
		lastRaw = raw
		if acceptCalls {
			var reply aispec.ChatCompletion
			if err := json.Unmarshal(raw, &reply); err == nil && len(reply.Choices) > 0 {
				res.calls = reply.Choices[0].Message.ToolCalls
				if len(res.calls) > MaxTaskSteps {
					res.calls = res.calls[:MaxTaskSteps]
				}
				res.reason = reply.Choices[0].Message.ReasoningContent
				if res.reason != "" && hooks.onReason != nil {
					_ = hooks.onReason(res.reason)
				}
				if reply.Choices[0].FinishReason != "" {
					finishReason = reply.Choices[0].FinishReason
				}
				if len(res.calls) > 0 {
					if hooks.onToolCalls != nil {
						hooks.onToolCalls(res.calls)
					}
					if hooks.onToolArgs != nil {
						for _, call := range res.calls {
							if call != nil && call.Function.Arguments != "" {
								hooks.onToolArgs(call.Function.Arguments)
							}
						}
					}
					if finishReason == "" {
						finishReason = "tool_calls"
					}
				}
			}
		}
		if draft {
			if content, ok := draftOutput(raw); ok {
				if err := add(content); err != nil {
					return res, err
				}
				_ = json.Unmarshal(raw, &event)
				res.Text = answer.String()
				event.Usage.merge(&usage)
				res.Tokens = usage.Tokens
				if hooks.onFinish != nil {
					hooks.onFinish("stop", raw)
				}
				return res, nil
			}
		}
		if err = json.Unmarshal(raw, &event); err != nil {
			return res, errors.New("模型返回格式无效")
		}
		if err = consume(event, false); err != nil {
			return res, err
		}
	}

	res.Text = answer.String()
	if strings.TrimSpace(res.Text) == "" && len(res.calls) == 0 {
		return res, errors.New("模型未返回文本")
	}
	if finishReason == "" {
		if len(res.calls) > 0 {
			finishReason = "tool_calls"
		} else {
			finishReason = "stop"
		}
	}
	if hooks.onFinish != nil {
		hooks.onFinish(finishReason, lastRaw)
	}
	if hooks.onUsage != nil && usage.Reported > 0 {
		cu := &aispec.ChatUsage{TotalTokens: usage.Tokens}
		if usage.MeasuredInput > 0 {
			cu.PromptTokens = usage.MeasuredInput
			cu.CompletionTokens = max(0, usage.Tokens-usage.MeasuredInput)
		}
		if usage.CacheReports > 0 {
			cu.PromptTokensDetails = &aispec.PromptTokensDetails{CachedTokens: usage.CachedInput}
		}
		hooks.onUsage(cu)
	}
	return res, nil
}

func hasToolNamed(tools []aispec.Tool, name string) bool {
	for _, t := range tools {
		if t.Function.Name == name {
			return true
		}
	}
	return false
}

func attachImagesToLastUser(msgs []aispec.ChatDetail, images []string) []aispec.ChatDetail {
	if len(images) == 0 || len(msgs) == 0 {
		return msgs
	}
	out := make([]aispec.ChatDetail, len(msgs))
	copy(out, msgs)
	last := len(out) - 1
	for last >= 0 && out[last].Role != "user" {
		last--
	}
	if last < 0 {
		return out
	}
	var parts []aispec.ChatContent
	switch existing := out[last].Content.(type) {
	case string:
		if existing != "" {
			parts = append(parts, aispec.ChatContent{Type: "text", Text: existing})
		}
	case []aispec.ChatContent:
		parts = append(parts, existing...)
	case []*aispec.ChatContent:
		for _, p := range existing {
			if p != nil {
				parts = append(parts, *p)
			}
		}
	}
	for _, img := range images {
		if img != "" {
			parts = append(parts, aispec.ChatContent{Type: "image_url", ImageUrl: map[string]string{"url": img}})
		}
	}
	out[last].Content = parts
	return out
}

func buildMessagesForChatter(prompt string, aiCfg *aispec.AIConfig, extraImages []string) []aispec.ChatDetail {
	var msgs []aispec.ChatDetail
	if len(aiCfg.RawMessages) > 0 {
		msgs = append([]aispec.ChatDetail(nil), aiCfg.RawMessages...)
	} else {
		parsed := aiprojection.Parse(prompt)
		proj := aiprojection.Project(aiprojection.ProjectionInput{Sections: parsed.Sections()})
		if len(proj.Messages) > 0 {
			msgs = proj.Messages
		} else {
			msgs = []aispec.ChatDetail{aispec.NewUserChatDetail(prompt)}
		}
	}
	var images []string
	for _, img := range aiCfg.Images {
		if img != nil && img.Url != "" {
			images = append(images, img.Url)
		}
	}
	images = append(images, extraImages...)
	if len(images) > 0 {
		msgs = attachImagesToLastUser(msgs, images)
	}
	return msgs
}

// buildChatter adapts FireBreak's model pool + routing policy into yaklang's
// aispec chatter signature so aicommon, liteforge, and reactloops share one path.
func (s Store) buildChatter(
	baseCtx context.Context,
	cfg Config,
	tier string,
	extraImages []string,
	onModel func(string),
	onFatal func(error),
	totalCalls *atomic.Int32,
	maxCalls int,
) func(string, ...aispec.AIConfigOption) (string, error) {
	return func(prompt string, opts ...aispec.AIConfigOption) (string, error) {
		fatal := func(err error) error {
			if err != nil && baseCtx.Err() == nil && onFatal != nil {
				onFatal(err)
			}
			return err
		}
		if maxCalls > 0 && totalCalls != nil && int(totalCalls.Add(1)) > maxCalls {
			return "", fatal(errors.New("模型连续校验失败或超出调用上限，已终止本次推理"))
		}
		aiCfg := aispec.NewDefaultAIConfig(opts...)
		ctx := aiCfg.Context
		if ctx == nil {
			ctx = baseCtx
		}
		msgs := buildMessagesForChatter(prompt, aiCfg, extraImages)

		hasImages := len(aiCfg.Images) > 0 || len(extraImages) > 0
		effectiveTier := tier
		if hasImages {
			effectiveTier = "vision"
		}
		candidates := cfg.candidates(effectiveTier, prompt)
		if hasImages && len(candidates) > 1 {
			candidates = candidates[:1]
		}

		// When a loop advertises directly_answer via native tools, some providers
		// still return a final answer in plain content with finish_reason="stop".
		// Buffer plain content until we know whether tool_calls arrived; if none
		// arrived, convert the completed response cleanly into a directly_answer call.
		wrapPlainToDirectlyAnswer := len(aiCfg.Tools) > 0 && aiCfg.ToolCallCallback != nil && hasToolNamed(aiCfg.Tools, "directly_answer")

		var lastErr error
		for _, p := range candidates {
			key, err := s.credential(ctx, p)
			if err != nil {
				lastErr = err
				continue
			}
			if aiCfg.ModelInfoCallback != nil {
				aiCfg.ModelInfoCallback(p.Provider, p.Model, p.ThinkingLevel)
			}

			var pipeMu sync.Mutex
			var pipeWG sync.WaitGroup
			var contentPW, reasonPW, argsPW *bufpipe.PipeWriter
			var contentStarted, reasonStarted, argsStarted bool
			var bufferedContent strings.Builder
			var sawToolCalls bool
			var sentToCaller bool

			startPipeHandler := func(handler func(io.Reader)) *bufpipe.PipeWriter {
				pr, pw := bufpipe.NewPipe()
				pipeWG.Add(1)
				go func() {
					defer pipeWG.Done()
					handler(pr)
				}()
				return pw
			}
			openContentPipe := func() *bufpipe.PipeWriter {
				pipeMu.Lock()
				defer pipeMu.Unlock()
				if !contentStarted && aiCfg.StreamHandler != nil {
					contentPW = startPipeHandler(aiCfg.StreamHandler)
					contentStarted = true
					sentToCaller = true
				}
				return contentPW
			}
			openReasonPipe := func() *bufpipe.PipeWriter {
				pipeMu.Lock()
				defer pipeMu.Unlock()
				if !reasonStarted && aiCfg.ReasonStreamHandler != nil {
					reasonPW = startPipeHandler(aiCfg.ReasonStreamHandler)
					reasonStarted = true
					sentToCaller = true
				}
				return reasonPW
			}
			openArgsPipe := func() *bufpipe.PipeWriter {
				pipeMu.Lock()
				defer pipeMu.Unlock()
				if !argsStarted && aiCfg.ToolCallArgumentsStreamHandler != nil {
					argsPW = startPipeHandler(aiCfg.ToolCallArgumentsStreamHandler)
					argsStarted = true
					sentToCaller = true
				}
				return argsPW
			}
			closePipes := func(err error) {
				pipeMu.Lock()
				cPW, rPW, aPW := contentPW, reasonPW, argsPW
				contentPW, reasonPW, argsPW = nil, nil, nil
				pipeMu.Unlock()
				for _, pw := range []*bufpipe.PipeWriter{cPW, rPW, aPW} {
					if pw != nil {
						if err != nil {
							_ = pw.CloseWithError(err)
						} else {
							_ = pw.Close()
						}
					}
				}
				pipeWG.Wait()
			}

			hooks := streamHooks{
				onHeaders: aiCfg.RawHTTPResponseHeaderCallback,
				onContent: func(delta string) error {
					if delta == "" {
						return nil
					}
					if wrapPlainToDirectlyAnswer && !sawToolCalls {
						bufferedContent.WriteString(delta)
						return nil
					}
					if pw := openContentPipe(); pw != nil {
						_, err := io.WriteString(pw, delta)
						return err
					}
					return nil
				},
				onReason: func(delta string) error {
					if delta == "" {
						return nil
					}
					if pw := openReasonPipe(); pw != nil {
						_, err := io.WriteString(pw, delta)
						return err
					}
					return nil
				},
				onToolCalls: func(calls []*aispec.ToolCall) {
					if !sawToolCalls && bufferedContent.Len() > 0 {
						if pw := openContentPipe(); pw != nil {
							_, _ = io.WriteString(pw, bufferedContent.String())
						}
						bufferedContent.Reset()
					}
					sawToolCalls = true
					sentToCaller = true
					if aiCfg.ToolCallCallback != nil {
						aiCfg.ToolCallCallback(calls)
					}
				},
				onToolArgs: func(args string) {
					if pw := openArgsPipe(); pw != nil {
						_, _ = io.WriteString(pw, args)
					}
				},
			}

			// Intercept finish only after potentially translating plain text into directly_answer.
			var finishReason string
			var finishBody []byte
			hooks.onFinish = func(reason string, raw []byte) {
				finishReason = reason
				finishBody = raw
			}
			hooks.onUsage = aiCfg.UsageCallback

			res, callErr := s.executeProfile(ctx, p, key, msgs, aiCfg.Tools, aiCfg.ToolChoice, !aiCfg.DisableStream, false, hooks)
			if callErr == nil {
				if wrapPlainToDirectlyAnswer && len(res.calls) == 0 && strings.TrimSpace(res.Text) != "" {
					trimmed := strings.TrimSpace(res.Text)
					if !(strings.HasPrefix(trimmed, "{") && strings.Contains(trimmed, `"@action"`)) {
						argsBytes, _ := json.Marshal(map[string]string{"answer_payload": res.Text})
						synth := &aispec.ToolCall{
							Index: 0,
							ID:    "call_direct_answer",
							Type:  "function",
							Function: aispec.FuncReturn{
								Name:      "directly_answer",
								Arguments: string(argsBytes),
							},
						}
						if aiCfg.ToolCallCallback != nil {
							aiCfg.ToolCallCallback([]*aispec.ToolCall{synth})
						}
						finishReason = "tool_calls"
						res.Text = ""
					} else if bufferedContent.Len() > 0 {
						if pw := openContentPipe(); pw != nil {
							_, _ = io.WriteString(pw, bufferedContent.String())
						}
					}
				} else if bufferedContent.Len() > 0 && !sawToolCalls {
					if pw := openContentPipe(); pw != nil {
						_, _ = io.WriteString(pw, bufferedContent.String())
					}
				}
				closePipes(nil)
				if aiCfg.FinishReasonCallback != nil && finishReason != "" {
					aiCfg.FinishReasonCallback(finishReason, finishBody)
				}
				if aiCfg.ModelInfoConfirmCallback != nil {
					aiCfg.ModelInfoConfirmCallback(p.Provider, p.Model, p.ThinkingLevel)
				}
				if onModel != nil {
					onModel(p.Model)
				}
				return res.Text, nil
			}

			closePipes(callErr)
			if ctx.Err() != nil {
				if aiCfg.HTTPErrorHandler != nil {
					aiCfg.HTTPErrorHandler(ctx.Err())
				}
				return "", ctx.Err()
			}
			if sentToCaller || bufferedContent.Len() > 0 {
				if aiCfg.HTTPErrorHandler != nil {
					aiCfg.HTTPErrorHandler(callErr)
				}
				return "", fatal(callErr)
			}
			lastErr = callErr
		}

		if hasImages {
			if lastErr != nil {
				err := imageGatewayError(lastErr)
				if aiCfg.HTTPErrorHandler != nil {
					aiCfg.HTTPErrorHandler(err)
				}
				return "", fatal(err)
			}
			return "", fatal(errors.New("未配置可接收图片的模型，可在输入框选择提取图片文字"))
		}
		if cfg.EnableBuiltinFallback {
			return "", fatal(ErrBuiltin)
		}
		if lastErr != nil {
			if aiCfg.HTTPErrorHandler != nil {
				aiCfg.HTTPErrorHandler(lastErr)
			}
			return "", fatal(lastErr)
		}
		return "", fatal(errors.New("当前档位没有可用模型，内置兜底已关闭"))
	}
}

// NewAICallbacks returns Quality, Speed, Vision, and Original AICallbackType
// adapters bound to the given Config snapshot. When defaultTier is specified
// ("lightweight", "intelligent", "vision"), the primary callbacks honor it.
func (s Store) NewAICallbacks(
	ctx context.Context,
	cfg Config,
	defaultTier string,
	extraImages []string,
	onModel func(string),
) (quality, speed, vision, original aicommon.AICallbackType) {
	return s.newAICallbacks(ctx, cfg, defaultTier, extraImages, onModel, nil, 0)
}

func (s Store) newAICallbacks(
	ctx context.Context,
	cfg Config,
	defaultTier string,
	extraImages []string,
	onModel func(string),
	onFatal func(error),
	maxCalls int,
) (quality, speed, vision, original aicommon.AICallbackType) {
	if defaultTier == "" {
		defaultTier = "intelligent"
	}
	var totalCalls atomic.Int32
	primary := aicommon.AIChatToAICallbackType(s.buildChatter(ctx, cfg, defaultTier, extraImages, onModel, onFatal, &totalCalls, maxCalls))
	speed = aicommon.AIChatToAICallbackType(s.buildChatter(ctx, cfg, "lightweight", extraImages, onModel, onFatal, &totalCalls, maxCalls))
	vision = aicommon.AIChatToAICallbackType(s.buildChatter(ctx, cfg, "vision", extraImages, onModel, onFatal, &totalCalls, maxCalls))
	return primary, speed, vision, primary
}
