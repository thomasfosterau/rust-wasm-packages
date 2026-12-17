/**
 * The `workerd` npm package ships no type declarations. Its `lib/main.js` is
 * CommonJS with an `exports.default` of the binary's path, so Node's ESM
 * loader hands the whole exports object over as the default import, while a
 * bundler unwraps it to the path.
 */
declare module "workerd" {
  const binary: string | { readonly default: string };
  export default binary;
}
