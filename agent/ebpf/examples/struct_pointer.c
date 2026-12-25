/* Phase 3 C practice: a struct, a pointer to it, and printf.
 *
 * Shows: struct definition, pointer declaration, -> operator, printf format
 * specifiers. Compile with: gcc -Wall -Wextra -o struct_pointer struct_pointer.c
 */

#include <stdio.h>

/* A tiny version of what a process event will look like in LinuxGuard. */
struct process_event {
    int pid;
    int ppid;
    unsigned int uid;
    const char *name; /* pointer to a string, not a string itself */
};

/* Takes a pointer to a struct and prints one line from it. */
static void print_event(const struct process_event *ev)
{
    printf("pid=%d ppid=%d uid=%u name=%s\n",
           ev->pid, ev->ppid, ev->uid, ev->name);
}

int main(void)
{
    /* A real struct living on the stack. */
    struct process_event ev = { .pid = 3110, .ppid = 3100, .uid = 1000, .name = "python3" };

    /* A pointer to it. ev_addr is the memory address of ev. */
    struct process_event *ev_ptr = &ev;

    printf("address of ev: %p\n", (void *)ev_ptr);
    printf("event via pointer: ");
    print_event(ev_ptr);

    /* Changing through the pointer changes the original. */
    ev_ptr->uid = 0;
    printf("after uid via pointer: ");
    print_event(&ev);

    return 0;
}
