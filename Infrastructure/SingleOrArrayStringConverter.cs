using System.Text.Json;
using System.Text.Json.Serialization;

namespace BiesenbergerIT.EndpointSicherheitscheck.Infrastructure;

public sealed class SingleOrArrayStringConverter : JsonConverter<string[]?>
{
    public override string[]? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
        {
            return null;
        }

        if (reader.TokenType == JsonTokenType.String)
        {
            return new[] { reader.GetString() ?? string.Empty };
        }

        if (reader.TokenType != JsonTokenType.StartArray)
        {
            return Array.Empty<string>();
        }

        var values = new List<string>();
        while (reader.Read())
        {
            if (reader.TokenType == JsonTokenType.EndArray)
            {
                break;
            }

            if (reader.TokenType == JsonTokenType.String)
            {
                values.Add(reader.GetString() ?? string.Empty);
            }
        }

        return values.ToArray();
    }

    public override void Write(Utf8JsonWriter writer, string[]? value, JsonSerializerOptions options)
    {
        JsonSerializer.Serialize(writer, value, options);
    }
}
