// Copyright (c) Incursa
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Incursa.OpenAI.Guardrails;

/// <summary>A normalized speaker turn, function call or function result.</summary>
public sealed record ConversationMessage(
    string? Role = null,
    string? Content = null,
    string? Type = null,
    string? ToolName = null,
    string? Arguments = null,
    string? Output = null,
    string? CallId = null)
{
    /// <summary>Gets the plain text of this turn for single-turn analyses.</summary>
    [JsonIgnore]
    public string Text => Arguments ?? Output ?? Content ?? string.Empty;
}

/// <summary>Normalizes Chat Completions and Responses payloads without modifying them.</summary>
public static class Conversation
{
    /// <summary>Converts a string, array or message envelope to ordered turns.</summary>
    public static IReadOnlyList<ConversationMessage> Normalize(JsonNode? input)
    {
        var result = new List<ConversationMessage>();
        Visit(input);
        return result;

        void Visit(JsonNode? node)
        {
            if (node is JsonArray array)
            {
                foreach (var entry in array)
                {
                    Visit(entry);
                }
            }
            else if (node is JsonValue)
            {
                result.Add(new("user", Stringify(node)));
            }
            else if (node is JsonObject item)
            {
                var role = Stringify(item["role"]);
                var type = Stringify(item["type"]);
                var id = Stringify(item["call_id"] ?? item["tool_call_id"] ?? item["id"]);
                if (type is "function_call" or "tool_call" or "custom_tool_call")
                {
                    AddCall(item, id);
                }
                else if (role == "tool" || type is "function_call_output" or "custom_tool_call_output")
                {
                    result.Add(new(Type: "function_call_output", ToolName: Stringify(item["name"]), Output: Content(item["output"] ?? item["content"]), CallId: id));
                }
                else if (role != null || item.ContainsKey("content"))
                {
                    if (item["content"] != null || item["refusal"] != null)
                    {
                        result.Add(new(role ?? "assistant", Content(item["content"] ?? item["refusal"])));
                    }

                    foreach (var call in item["tool_calls"]?.AsArray().OfType<JsonObject>() ?? [])
                    {
                        AddCall(call, Stringify(call["id"]));
                    }

                    if (item["function_call"] is JsonObject function)
                    {
                        AddCall(function, null);
                    }
                }
                else if ((item["messages"] ?? item["conversation"] ?? item["conversation_history"] ?? item["input"] ?? item["output"] ?? item["message"]) is { } nested)
                {
                    Visit(nested);
                }
            }
        }

        void AddCall(JsonObject item, string? id)
        {
            var function = item["function"] ?? item;
            result.Add(new(Type: "function_call", ToolName: Stringify(function["name"]),
                Arguments: Stringify(function["arguments"] ?? function["input"]), CallId: id));
        }
    }

    /// <summary>Extracts text and refusals from every choice and output message.</summary>
    public static string OutputText(JsonObject response) =>
        string.Join("\n", OutputMessages(response).Where(m => m.Content != null).Select(m => m.Content));

    internal static IReadOnlyList<ConversationMessage> OutputMessages(JsonObject response)
    {
        if (response["choices"] is JsonArray choices)
        {
            return choices.SelectMany(c => Normalize(c?["message"])).ToArray();
        }

        var messages = Normalize(response["output"]);
        if (response["output_text"] is JsonValue text && !messages.Any(m => m.Content == text.ToString()))
        {
            return [.. messages, new("assistant", text.ToString())];
        }

        return messages;
    }

    internal static string Content(JsonNode? node) =>
        node is JsonArray parts
            ? string.Concat(parts.Select(p => p is JsonObject ? Stringify(p["text"] ?? p["refusal"]) : Stringify(p)))
            : Stringify(node) ?? string.Empty;

    private static string? Stringify(JsonNode? node) => node is JsonValue ? node.ToString() : node?.ToJsonString();
}
