"""A small JSON Schema validator for the subset FastAPI publishes in /openapi.json.

It handles `$ref`, `type`, `properties`, `required`, `items`, `anyOf` and `enum`,
and refuses any other keyword rather than silently ignoring it. Unlike JSON
Schema's default, a property the schema does not declare is an error: every
field a response carries must be published.
"""

ANNOTATIONS = {"title", "description"}
KEYWORDS = {"$ref", "type", "properties", "required", "items", "anyOf", "enum"}

TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}


def resolve(schema: dict, openapi: dict) -> dict:
    """The schema a `$ref` points at, or the schema itself when it is no `$ref`."""
    if "$ref" not in schema:
        return schema
    name = schema["$ref"].removeprefix("#/components/schemas/")
    return openapi["components"]["schemas"][name]


def schema_errors(instance, schema: dict, openapi: dict, path: str = "$") -> list[str]:
    """Every way `instance` breaks `schema`; empty when it validates."""
    unknown = set(schema) - KEYWORDS - ANNOTATIONS
    if unknown:
        raise ValueError(f"{path}: unsupported schema keywords {sorted(unknown)}")
    if "$ref" in schema:
        return schema_errors(instance, resolve(schema, openapi), openapi, path)
    if "anyOf" in schema:
        options = [schema_errors(instance, s, openapi, path) for s in schema["anyOf"]]
        if all(options):
            return [f"{path}: matches no anyOf option: {options}"]
        return []
    if "type" in schema and not TYPES[schema["type"]](instance):
        return [f"{path}: {instance!r} is not of type {schema['type']}"]
    if "enum" in schema and instance not in schema["enum"]:
        return [f"{path}: {instance!r} is not one of {schema['enum']}"]
    errors = []
    if isinstance(instance, dict):
        properties = schema.get("properties", {})
        errors += [
            f"{path}: required property {key!r} is missing"
            for key in schema.get("required", [])
            if key not in instance
        ]
        for key, value in instance.items():
            if key not in properties:
                errors.append(f"{path}: property {key!r} is not published")
            else:
                errors += schema_errors(
                    value, properties[key], openapi, f"{path}.{key}"
                )
    if isinstance(instance, list) and "items" in schema:
        for i, item in enumerate(instance):
            errors += schema_errors(item, schema["items"], openapi, f"{path}[{i}]")
    return errors
