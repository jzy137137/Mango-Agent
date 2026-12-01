/* Teaching fixture only. Not firmware and not a reproduced vulnerability. */
void handler(void *wp)
{
    char *value = websGetVar(wp, "value", "");
    system(value);
}
