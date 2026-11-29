// The one Vite feature the architecture test uses; the types are declared here so that vite
// itself need not be a direct dependency.
interface ImportMeta {
  glob(
    pattern: string,
    options: { query: "?raw"; import: "default"; eager: true },
  ): Record<string, string>;
}
