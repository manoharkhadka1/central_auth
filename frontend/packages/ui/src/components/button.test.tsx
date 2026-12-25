import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { Button } from "./button";

describe("Button", () => {
  it("renders a child element with button styling when asChild (regression: Slot needs one child)", () => {
    const onError = vi.spyOn(console, "error").mockImplementation(() => {});
    render(
      <Button asChild>
        <a href="/login">Home</a>
      </Button>,
    );
    const link = screen.getByRole("link", { name: "Home" });
    expect(link).toHaveAttribute("href", "/login");
    expect(link.className).toContain("inline-flex");
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
    expect(onError).not.toHaveBeenCalled();
    onError.mockRestore();
  });

  it("disables and marks busy while loading", () => {
    render(<Button loading>Save</Button>);
    const btn = screen.getByRole("button", { name: "Save" });
    expect(btn).toBeDisabled();
    expect(btn).toHaveAttribute("aria-busy", "true");
  });
});
