export function check(token: string | undefined): boolean {
  if (token) {
    return true;
  }
  return false;
}
