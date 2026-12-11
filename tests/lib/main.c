#include <stdio.h>
#include "mathlib.h"
int main(void) {
    printf("add(2, 3) = %d\n", add(2, 3));
    Vec2 v = {3.0, 4.0};
    printf("length = %.1f\n", length(v));
    char* s = greet("C");
    printf("%s\n", s);
    nova_free_string(s);
    int64_t xs[] = {1, 2, 3, 4};
    printf("sum = %lld\n", (long long)sumArray(xs, 4));
    return 0;
}
