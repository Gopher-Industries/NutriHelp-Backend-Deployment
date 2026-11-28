# BE-02 Nutrition Response Contract (Draft)

**Project:** NutriHelp — Gopher Industries  
**Task:** BE-02 — Nutrition Lookup and Response Fix  
**Team:** Backend Development  
**Developer:** Sriee Raswanth Ramesh  
**Development Branch:** `be02-nutrition-lookup-fix`  
**Status:** In Progress — Local implementation and isolated testing completed; final integration and team review pending.

## 1. Task Overview

BE-02 focuses on improving how NutriHelp retrieves nutritional information and returns it through its backend API.

The main objective is to provide reliable nutrition information using USDA FoodData Central while maintaining compatibility with the NutriHelp Model Context Protocol (MCP) nutrition lookup tool.

The nutrition lookup should remain read-only and must not modify existing recipes or nutrition records.

The work involves investigating the original implementation, adapting existing USDA nutrition logic, updating the API controller, testing the response structure and documenting the results.

## 2. Initial Backend Investigation

The original nutrition search implementation retrieved food information directly from the Supabase database.

During the initial investigation, I worked on the following:

- Reviewed the existing nutrition search controller and backend structure.
- Examined the food search API routes and Joi validation rules.
- Corrected the initial food database table reference.
- Improved controller error handling to avoid exposing internal database errors.
- Created isolated tests to check the existing nutrition lookup behaviour.
- Reviewed the nutrition fields expected by the MCP server.

Following guidance from Ruiyuan, I changed the implementation approach to reuse Hashem's existing USDA FoodData Central nutrition logic.

This was recommended because the existing food database contained inconsistent nutritional values and unclear measurement assumptions.

The revised implementation uses USDA as the nutritional data source instead of relying on the original database records.

## 3. USDA Nutrition Integration

I reviewed Hashem's USDA nutrition implementation from NutriHelp API Pull Request #318 and adapted the relevant components for the NutriHelp Backend Deployment repository.

The implementation consists of four modules located in:

`services/nutritionSources/`

### 3.1 USDA API Client — usdaClient.js

The `usdaClient.js` module communicates with USDA FoodData Central.

Its main functions are:

- `searchFoods()` — searches USDA food records using an ingredient or food name.
- `getFood()` — retrieves a specific USDA food record, including available portion information.

The module also supports:

- API-key configuration through environment variables.
- Request timeout handling.
- USDA rate-limit detection.
- Safe handling of unavailable upstream services.
- Read-only HTTP requests.

During initial live testing, the client used the rate-limited USDA `DEMO_KEY` because a dedicated API key had not been configured.

### 3.2 Nutrient Mapping — nutrientMapper.js

The `nutrientMapper.js` module converts USDA nutrient information into the field names and units required by the current backend implementation.

It performs the following operations:

- Maps USDA nutrient identifiers to NutriHelp nutrition fields.
- Converts nutrient units where required.
- Preserves genuinely missing nutrient values as `null`.
- Supports nutrient data returned in both USDA search and food-detail formats.
- Checks whether essential nutrient information is available.
- Rounds calorie values according to the reused mapper's implementation.

The nutritional measurement basis is **per 100 grams of food**.

The mapped units are:

| Nutrient | Output unit |
|---|---|
| Calories | kcal |
| Protein | g |
| Fat | g |
| Carbohydrates | g |
| Fiber | g |
| Sugar | g |
| Sodium | g |
| Vitamin A | g |
| Vitamin B | g |
| Vitamin C | g |
| Vitamin D | g |

For example, USDA sodium values reported in milligrams are converted into grams.

Missing nutrient values are not automatically replaced with zero because an unavailable measurement is different from a measured value of zero.

The reused implementation maps `vitamin_b` to vitamin B12. This interpretation should remain documented because the general field name does not identify a specific B vitamin.

### 3.3 Food Matching — foodMatcher.js

The `foodMatcher.js` module identifies relevant USDA food records based on the requested food name.

USDA search results are not always returned in the most suitable order.

For example, searching for a food name can return processed foods or products containing that ingredient rather than the plain ingredient itself.

The matcher addresses this by:

- Comparing requested food names against USDA descriptions.
- Ranking candidates using matching scores.
- Considering whether the record describes the actual ingredient.
- Accounting for raw and processed food descriptions.
- Identifying potentially misleading results.
- Classifying selected matches as high or low confidence.

Low-confidence results are not automatically treated as verified nutrition information by the updated controller.

### 3.4 Nutrition Lookup Service — index.js

The `index.js` module coordinates the USDA nutrition lookup process.

The main function is:

`lookupIngredient(name)`

The lookup process follows these steps:

1. Receives the food or ingredient name.
2. Searches USDA FoodData Central.
3. Evaluates the returned food candidates.
4. Selects a matching food record when possible.
5. Maps the USDA nutritional information.
6. Retrieves available food portion information.
7. Returns the selected result and confidence information.

The service also supports in-memory caching and optional LLM-assisted candidate selection.

The LLM-assisted process is designed to select from USDA candidates rather than generate nutritional values.

The lookup path does not perform database-writing operations.

## 4. Updated Backend API

### 4.1 API Endpoint

**HTTP Method:** GET

**Endpoint:** `/api/fooddata/search`

**Example Request:**

`GET /api/fooddata/search?query=apple`

The existing backend controller was updated to call the USDA nutrition lookup service instead of directly searching the original Supabase food database.

### 4.2 Backend Response Structure

The backend retains the response structure expected by the MCP integration.

Successful response:

```json
{
  "success": true,
  "data": []
}
```

When a sufficiently confident matching food is available, the `data` array contains one formatted nutrition record.

The returned record includes the following types of information:

- Numeric USDA food ID.
- USDA food description.
- USDA record type.
- Nutritional values.
- Serving-size information.
- USDA source name and identifier.
- Measurement basis.
- Explicit nutrient units.

The current controller reports a serving-size basis of `100 g`.

When no food is found, or when a selected match is rejected due to low confidence, the controller currently returns an empty `data` array.

### 4.3 Read-Only Behaviour

The updated nutrition search endpoint retrieves and formats nutritional information without saving recipes or modifying database records.

The existing recipe-saving functionality is not used by this endpoint.

This keeps BE-02 focused on nutrition retrieval and response formatting.

## 5. MCP Nutrition Response Compatibility

The NutriHelp MCP nutrition lookup tool expects the backend endpoint to return food records inside the `data` array.

The expected nutrition fields are:

- `name`
- `category`
- `calories`
- `fat`
- `carbohydrates`
- `protein`
- `fiber`
- `vitamin_a`
- `vitamin_b`
- `vitamin_c`
- `vitamin_d`
- `sodium`
- `sugar`
- `serving_size`

The backend also provides a numeric `id`, which the MCP server can use for food candidate identification.

Nutrition fields must contain numerical values or `null`. Numeric strings are not accepted by the existing MCP nutrition parser.

### 5.1 Additional USDA Metadata

The updated backend response also provides:

- `source`
- `source_id`
- `measurement_basis`
- `units`

These fields make the origin and interpretation of nutritional values more explicit.

However, the existing MCP parser may remove additional fields that are not included in its defined output schema.

Therefore, although the backend response contains this metadata, its preservation in the final MCP response has not yet been verified.

### 5.2 Category Field

The controller currently uses the USDA record type for the `category` field.

This is not necessarily equivalent to a food group, such as fruit or vegetables.

The interpretation of this field should be reviewed during the final integration stage.

## 6. Input Validation

The existing food search route uses Joi validation.

The validation requirements are:

- The query parameter must be provided.
- The minimum permitted query length is 2 characters.
- The maximum permitted query length is 50 characters.
- Missing or invalid queries must be rejected.

These rules are documented in the OpenAPI specification.

## 7. Error Handling

The controller handles common lookup failures and unexpected errors without exposing sensitive internal exception details.

| Scenario | HTTP Status | Expected behaviour |
|---|---|---|
| Successful lookup | 200 | Returns formatted nutrition data |
| No food found | 200 | Returns an empty array |
| Low-confidence match | 200 | Returns an empty array |
| Invalid or missing query | 400 | Rejects the request |
| Unexpected internal failure | 500 | Returns a generic error message |
| USDA unavailable | 503 | Returns an unavailable response |
| USDA rate limited | 503 | Returns an unavailable response |

For internal errors, the controller uses the message:

`Nutrition lookup failed`

For USDA availability failures, the controller uses:

`Nutrition lookup unavailable`

These behaviours have been verified through isolated controller tests. Live endpoint error scenarios still require integration testing.

## 8. Testing and Verification

### 8.1 Automated BE-02 Tests

The latest local BE-02 test run was completed successfully.

**Result: 14 tests passed, 0 failures.**

The tests cover the USDA controller, food search validation and API routing.

**USDA Controller Tests — 9**

1. Uses the USDA nutrition lookup service.
2. Returns an empty array when no food matches.
3. Handles USDA service unavailability.
4. Handles USDA rate limiting.
5. Rejects missing food queries.
6. Excludes low-confidence matches.
7. Returns numerical nutrition fields with source and unit metadata.
8. Preserves missing nutrient values as `null`.
9. Prevents internal error details from being exposed.

**Input Validation Tests — 3**

10. Rejects a missing food query.
11. Rejects a one-character food query.
12. Accepts a valid food query.

**API Route Tests — 2**

13. Accepts a valid food search request.
14. Rejects an invalid one-character request.

The automated tests use mocked dependencies.

Passing these tests demonstrates that the tested components behave as expected under the simulated scenarios.

However, these results do not independently prove that the complete HTTP endpoint and MCP integration work in a deployed environment.

### 8.2 Nutrient Mapping Verification

Synthetic USDA-style nutrient data was used to verify the nutrient-mapping functionality.

The test confirmed:

- Calories: 95 kcal.
- Sodium: 0.002 g.
- Vitamin C: 0.0084 g.
- Missing sugar remains `null`.
- Core nutrient validation succeeds.

The terminal output confirmed that the USDA nutrient mapper test passed.

### 8.3 Food Matching Verification

Synthetic USDA food records were used to test the food-matching logic.

The matcher:

- Prioritised an appropriate raw apple record over a dried apple record.
- Returned high confidence for the preferred apple candidate.
- Assigned low confidence to an inappropriate water convolvulus match when searching for water.

These tests provided evidence that matching confidence can help identify uncertain food selections.

### 8.4 Combined USDA Lookup Verification

A simulated USDA response was used to test the combined lookup functionality.

This checked the interaction between the USDA client, food matcher, nutrient mapper and nutrition lookup service.

The test results included:

| Field | Result |
|---|---|
| Lookup status | Found |
| Selected food | Apple, raw |
| Matching confidence | High |
| Calories | 52 kcal per 100 g |
| Sodium | 0.001 g per 100 g |
| Portion records | 1 |

The combined lookup test passed.

This was an isolated test using mocked USDA responses rather than a live HTTP request.

### 8.5 Live USDA API Verification

The USDA HTTP client was tested using the real USDA FoodData Central service.

A live search for `apple` successfully returned three USDA food records.

The results included apple-containing foods with their USDA identifiers and nutrient information.

This confirmed that the backend USDA client could communicate with the external API and retrieve real data.

The client used the rate-limited `DEMO_KEY` during this test.

### 8.6 Live Nutrition Lookup Verification

The complete `lookupIngredient('apple')` service was subsequently tested using live USDA data.

The result was:

| Field | Result |
|---|---|
| Lookup status | Found |
| Selected food | Apples, raw, without skin |
| USDA ID | 171689 |
| Confidence | Low |
| Calories | 48 kcal per 100 g |
| Protein | 0.27 g per 100 g |
| Portion records | 4 |

The live test confirmed that the lookup service could retrieve, process and return real USDA nutrient information.

However, the selected match was classified as low confidence.

This result revealed a limitation requiring further investigation before final integration.

## 9. OpenAPI Documentation

The backend OpenAPI specification is maintained in:

`index.yaml`

The nutrition search endpoint documentation was updated to reflect the new USDA-based implementation.

The documentation includes:

- USDA FoodData Central as the nutrition source.
- Read-only nutrition search behaviour.
- Required search query parameter.
- Input validation limits.
- Successful nutrition response structure.
- Numerical nutrient fields.
- USDA source metadata.
- Per-100g measurement basis.
- Explicit nutrient units.
- HTTP 200, 400, 500 and 503 response descriptions.

### 9.1 Documentation Verification

Targeted YAML parsing and inspection checks were completed successfully.

The updated specification recognised 79 API paths, including the nutrition search endpoint.

Additional checks confirmed:

- The endpoint was present.
- The required query parameter was defined.
- The expected response codes were included.
- Nutrient fields had numerical types.
- Source and measurement metadata had appropriate field types.

### 9.2 Outstanding Validation Issue

Full OpenAPI validation remains pending.

An unresolved `IngredientSubstitutionResponse` reference was identified elsewhere in the specification.

This issue should be investigated separately from the BE-02 nutrition endpoint.

The successful targeted checks must not be presented as proof that the entire OpenAPI specification has passed validation.

## 10. Current Technical Issue

During the live USDA nutrition lookup test, the service selected:

**Apples, raw, without skin**

The lookup returned valid nutritional information, but the food matcher assigned the result low confidence.

The updated backend controller currently excludes low-confidence food matches from successful nutrition responses.

This creates a situation where the USDA service can retrieve nutrition data, but the MCP-facing controller may return an empty array for the same search.

The next step is to investigate the food-matching scores and determine why the selected result received low confidence.

Any proposed adjustment should be tested carefully to avoid accepting inappropriate food matches.

The final match-selection policy should also be confirmed with the team.

## 11. Remaining Technical Work

The following activities remain:

1. Investigate the low-confidence USDA food-matching issue.
2. Review the food-matching scores and candidate selection logic.
3. Confirm acceptable matching behaviour with Ruiyuan or the relevant team lead.
4. Verify the actual backend HTTP endpoint.
5. Test the complete backend-to-MCP integration.
6. Confirm whether source and unit metadata are preserved in the MCP response.
7. Complete final regression testing and outstanding validation checks.
8. Update technical documentation based on the final results.
9. Commit and review the remaining local implementation changes.
10. Follow the team-approved GitHub fork and Pull Request workflow.
11. Submit the code for team review.

## 12. Current Development Status

**Task:** BE-02 — Nutrition Lookup and Response Fix

**Working Branch:** `be02-nutrition-lookup-fix`

### Completed Locally

- Initial backend nutrition lookup investigation.
- Correction of the original database table reference.
- Improvement of controller error handling.
- Review of MCP nutrition response requirements.
- Review and adaptation of Hashem's USDA nutrition modules.
- Integration of the USDA lookup service into the backend controller.
- Fourteen passing automated BE-02 tests.
- Nutrient mapping and food-matching verification.
- Successful mocked combined lookup testing.
- Successful live USDA API connection.
- Successful live nutrition lookup with a low-confidence result.
- Updated OpenAPI documentation.
- Targeted YAML and response-schema verification.
- Identification of the remaining matching-confidence issue.

### Git and Submission Status

The BE-02 implementation is maintained on the `be02-nutrition-lookup-fix` development branch.

Local Git commits provide evidence of the initial implementation and documentation work.

The latest USDA-related changes are being prepared for a local commit and subsequent team review.

The implementation has not yet been submitted through the team-approved fork and Pull Request workflow.

Final HTTP/MCP integration verification and team review remain pending.

### Overall Status: In Progress

The main USDA-based nutrition lookup implementation is available locally, and the isolated BE-02 tests have passed.

Real USDA data retrieval has also been verified.

The task cannot yet be considered fully complete because food-matching confidence, actual endpoint behaviour, MCP compatibility, final verification and code review still require attention.

## 13. Additional Technical Testing and MCP Integration Verification

### 13.1 Overview

Following the initial USDA nutrition lookup implementation, I carried out additional testing to verify the reliability of the backend API and its compatibility with the NutriHelp MCP nutrition lookup tool.

The testing covered HTTP request validation, successful nutrition responses, USDA service failure handling and cross-project compatibility.

### 13.2 Backend HTTP Testing

I used Express and Supertest to test the backend nutrition endpoint without starting the full application server.

Three isolated HTTP checks passed:

1. HTTP 400 - Verified that a one-character food query is rejected by the Joi validation middleware.
2. HTTP 200 - Verified that a valid food query returns nutritional information with numeric values, USDA source information and units.
3. HTTP 503 - Verified that a simulated USDA service failure returns an appropriate error response without exposing internal details.

These tests used isolated application setups and mocked external dependencies.

### 13.3 MCP Nutrition Tests

I cloned the NutriHelp MCP server repository into a separate local directory and installed its dependencies.

The MCP project required Node.js 24, while my existing environment used Node.js 22. I ran Node.js 24 temporarily without replacing the original installation.

I successfully executed the existing MCP nutrition test suite, with all nine tests passing.

I then created two additional local verification tests:

- BE-02 USDA-to-MCP Compatibility Test
- BE-02 Backend-to-MCP Cross-Project Integration Test

All three MCP test files were executed together, producing 11 passing tests with no failures.

### 13.4 Cross-Project Integration Verification

The cross-project test used the actual BE-02 backend controller and Express food search route to generate a nutrition response.

The response was passed to the real MCP nutrition lookup handler through a mocked upstream HTTP interaction.

The test confirmed:

- Backend HTTP status: 200
- Selected food: Apples, raw
- Calories: 52 kcal per 100 g
- MCP nutrition results: 1
- Numeric nutrient values were preserved.
- Missing nutrient values remained null.
- The MCP handler successfully processed the backend response.

This demonstrated compatibility between the two projects under simulated conditions. Live end-to-end communication between deployed services has not yet been verified.

### 13.5 Food-Matching Investigation

During live USDA testing, I identified a low-confidence food-matching issue.

The highest-ranked apple candidate received a score of 132, while the second candidate received 128.

The score difference was 4, which is below the configured confidence margin of 5.

I inspected the food-matching logic and confirmed that the algorithm was behaving according to its existing confidence rules.

The confidence threshold has not been changed because lowering it without further testing could result in incorrect food selection.

### 13.6 MCP Metadata Limitation

The backend includes additional USDA information such as:

- source
- source_id
- measurement_basis
- units

The existing MCP nutrition lookup handler currently projects only the fields defined in its nutrition output schema.

As a result, the additional source and unit metadata is not included in the final MCP nutrition item.

This behaviour was confirmed through local compatibility testing and should be reviewed with the team before any changes are made to the MCP output contract.

### 13.7 Updated Testing Summary

| Verification | Result |
|---|---|
| Backend BE-02 automated tests | 14 passed |
| Isolated HTTP checks | 3 passed |
| Existing MCP nutrition tests | 9 passed |
| Additional MCP compatibility test | 1 passed |
| Cross-project integration test | 1 passed |
| Combined MCP test run | 11 passed |
| Live USDA data retrieval | Successful |
| Fully live backend-to-MCP integration | Pending |

The combined MCP run includes the nine existing tests and two additional tests. These results should not be counted twice.

### 13.8 Remaining Technical Work

The following tasks remain:

1. Investigate and review the low-confidence food-matching behaviour.
2. Confirm whether MCP should expose USDA source and unit metadata.
3. Complete live backend-to-MCP integration testing in an approved environment.
4. Perform final regression and API documentation checks.
5. Publish the backend development branch using the approved GitHub fork workflow.
6. Create a Pull Request for code review.
7. Address any feedback received from the team.

### 13.9 Current Status

The BE-02 USDA nutrition lookup implementation is available locally and has passed the targeted backend, HTTP and MCP compatibility tests.

The backend changes have been recorded in three local Git commits on the `be02-nutrition-lookup-fix` branch.

The additional MCP verification tests remain local and have not been committed to the MCP repository.

Overall status: In Progress.

The remaining work focuses on final integration verification, resolving identified limitations and submitting the implementation for team review.
