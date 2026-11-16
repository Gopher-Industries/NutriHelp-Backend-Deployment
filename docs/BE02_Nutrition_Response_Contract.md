
# BE-02 Nutrition Response Contract (Draft)

## API Endpoint
GET /api/fooddata/search?query=apple

## Current Response Structure
{
  "success": true,
  "data": []
}

## Expected MCP Nutrition Fields

- id: Number (used to identify food candidates)
- name: String
- category: String or null
- calories: Number or null
- fat: Number or null
- carbohydrates: Number or null
- protein: Number or null
- fiber: Number or null
- vitamin_a: Number or null
- vitamin_b: Number or null
- vitamin_c: Number or null
- vitamin_d: Number or null
- sodium: Number or null
- sugar: Number or null
- serving_size: String or null

## Rules

1. Use the field names expected by the MCP server.
2. Do not invent missing nutritional values.
3. Keep genuinely missing values as null.
4. Do not assume nutrient units or serving sizes.
5. Confirm database column mappings before implementation.

## Pending Confirmation

- Actual food_database column names
- Nutrient measurement units
- Serving-size basis
- Approval of the proposed response format

## Testing Progress

Seven isolated unit tests passed locally.
Full backend-MCP integration testing is pending.
