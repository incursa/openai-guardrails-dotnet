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

using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text.Json;
using Incursa.OpenAI.Guardrails;

namespace PackageConsumer;

internal static class Program
{
    public static void Main(string[] args)
    {
        var assembly = typeof(GuardrailRuntime).Assembly;
        var version = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (version != $"{args[0]}+{args[1]}")
        {
            throw new InvalidDataException($"Unexpected assembly version or commit {version}.");
        }

        using var stream = File.OpenRead(assembly.Location);
        using var pe = new PEReader(stream);
        var entries = pe.ReadDebugDirectory();
        if (!entries.Any(entry => entry.Type == DebugDirectoryEntryType.Reproducible))
        {
            throw new InvalidDataException("The assembly lacks the deterministic build marker.");
        }

        var embedded = entries.Single(entry => entry.Type == DebugDirectoryEntryType.EmbeddedPortablePdb);
        using var provider = pe.ReadEmbeddedPortablePdbDebugDirectoryData(embedded);
        var pdb = provider.GetMetadataReader();
        var sourceLink = new Guid("CC110556-A091-4D38-9FEC-25AB9A351A6A");
        var record = pdb.CustomDebugInformation.Select(handle => pdb.GetCustomDebugInformation(handle))
            .Single(info => pdb.GetGuid(info.Kind) == sourceLink);
        using var json = JsonDocument.Parse(pdb.GetBlobBytes(record.Value));
        var mapping = json.RootElement.GetProperty("documents").EnumerateObject().Single();
        if (mapping.Value.GetString() != $"https://raw.githubusercontent.com/incursa/openai-guardrails-dotnet/{args[1]}/*")
        {
            throw new InvalidDataException("Source Link does not match the package repository and commit.");
        }
    }
}
