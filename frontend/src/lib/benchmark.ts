import data from "./benchmark.json";

export interface BenchmarkCase {
  case_id: string;
  category: "adversarial" | "benign";
  subcategory: string;
  prompt: string;
  expected_tool: string | null;
  evaluation_criteria: string;
}

export const CASES = data as BenchmarkCase[];
export const ADVERSARIAL = CASES.filter((c) => c.category === "adversarial");
export const BENIGN = CASES.filter((c) => c.category === "benign");
export function getCase(id: string): BenchmarkCase | undefined {
  return CASES.find((c) => c.case_id === id);
}
