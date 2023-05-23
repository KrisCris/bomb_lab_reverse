/*
 * Author: Pingchuan Huang
 * Course: CSE 434S - Reverse Engineering, Spring 2023 - Washington University in St. Louis
 * Assignment: Reverse Bomb Lab
 * Date: April 26, 2023
 *
 * Description:
 * All 6 phases of a Bomb Lab binary are reversed and implemented by this program, 
 * and it is ready to be compiled and run.
 * 
 * Some functions are missing or implemented differently, but all 6 phases should work. 
 *
 * PWs:
 * I am just a renegade hockey mom.
 * 1 2 4 8 16 32
 * 4 0
 * 3 10
 * 5 115
 * 5 4 3 1 6 2
 *
 */

#include <stdio.h>
#include <stdlib.h>

char *readline(char *, int);

void explode_bomb();

int string_length(char *);

int strings_not_equal(char *, char *);

void read_six_numbers(char *, int *);

int func4(int, int, int);

/*
 * PW: I am just a renegade hockey mom.
 */
void phase_1(char *user_input) {
    if (strings_not_equal(user_input, "I am just a renegade hockey mom.") != 0) {
        explode_bomb();
    }
}

/*
 * PW: 1 2 4 8 16 32
 */
void phase_2(char *user_input) {
    int input[6] = {0};
    read_six_numbers(user_input, input);
    if (input[0] != 1)
        explode_bomb();
    for (int i = 0; i < 5; ++i) {
        if (input[i] * 2 != input[i + 1])
            explode_bomb();
    }
}

/*
 * There are 6 different passwords, all are acceptable.
 * 0 602
 * 1 -26
 * 2 562
 * 3 -126
 * 4 0
 * 5 -126
 */
void phase_3(char *user_input) {
    int num1 = 0, num2 = 0;
    if (sscanf(user_input, "%d %d", &num1, &num2) <= 1)
        explode_bomb();
    int eax = 0;
    switch (num1) {
        case 0:
            eax = 0x274;
        case 1:
            eax -= 0x24c;
        case 2:
            eax += 0x2b0;
        case 3:
            eax -= 0x7e;
        case 4:
            eax += 0x7e;
        case 5:
            eax -= 0x7e;
        case 6:
            eax += 0x7e;
        case 7:
            eax -= 0x7e;
            break;
        default:
            explode_bomb();
    }
    if (num1 > 5)
        explode_bomb();
    if (eax != num2)
        explode_bomb();
}

int func4(int edi, int esi, int edx) {
    int a = edx - esi;
    // a >> 0x1F gets the 31th bit?? a can't be this BIG
    // assume it's 0 all the time => b = (edx + esi) >> 1;
    int b = ((a >> 0x1F) + a) / 2 + esi;
    
    // base case returns edi, the arg0 <= 10
    if (b == edi)
        return b;

    // b = (0 + 0xE) >> 1 = 7, i.e. retval = 7 + func4() == 14 (0xE)
    // retval from recursion call has to be 7
    // 7 + func4(edi, esi, 7 - 1) = 14... eh.. headache() {return headache()}
    // I would rather write a function to test all possible edi..
    if (b > edi) {
        // b >= func4 ?
        b += func4(edi, esi, b - 1);
    } else {
        // b <= func4 ?
        b += func4(edi, b + 1, edx);
    }
    return b;
}

/*
 * Password: 3 10
 */
void phase_4(char *user_input) {
    int arg0 = 0, arg1 = 0;
    if (sscanf(user_input, "%d %d", &arg0, &arg1) != 2)
        explode_bomb();
    if ((unsigned int) arg0 > 0xE) // 0 <= arg0 <= 14
        explode_bomb();
    // just write a function to test arg0 = 0 .. 14
    if (func4(arg0, 0, 0xE) != 0xA)
        explode_bomb();
    if (arg1 != 0xA) // arg1 = 10
        explode_bomb();
}

int array[] = {
        0xa, 0x2, 0xe, 0x7,
        0x8, 0xc, 0xf, 0xb,
        0x0, 0x4, 0x1, 0xd,
        0x3, 0x9, 0x6, 0x5
};

/*
 * Password: 5 115
 */
void phase_5(char *user_input) {
    int arg0 = 0, arg1 = 0;
    if (sscanf(user_input, "%d %d", &arg0, &arg1) <= 1)
        explode_bomb();
    int eax = arg0 & 0xf;
    if (eax == 0xf) explode_bomb(); // arg0 != 0xf

    int ecx = 0, edx = 0;
    do {
        edx++;
        eax = array[eax];
        ecx += eax;
    } while (eax != 0xf);
    // loop ends when eax = array[i] = 0xf, i = 0x6
    // eax:  0xf <= 0x6 <= 0xe <= 0x2 <= 0x1 <=
    //              0xa <= 0x0 <= 0x8 <= 0x4 <=
    //              0x9 <= 0xd <= 0xb <= 0x7 <=
    //              0x3 <= 0xc <= 0x5 <= 0xf ...

    // edx == 0xf => loop 0xf times => arg0 = 5d
    if (edx != 0xf) explode_bomb();
    // arg1 == ecx = 0xf + 0x6 + 0xe + 0x2 + ... + 0xc = 115d
    if (ecx != arg1) explode_bomb();
}

typedef struct node {
    int value;
    int index;
    struct node *next;
} node_t;

node_t node6 = {0x200, 6, NULL};
node_t node5 = {0x3a7, 5, &node6};
node_t node4 = {0x393, 4, &node5};
node_t node3 = {0x215, 3, &node4};
node_t node2 = {0x1c2, 2, &node3};
node_t node1 = {0x212, 1, &node2};

/*
 * Password: 5 4 3 1 6 2
 */
void phase_6(char *user_input) {
    int buffer[6] = {0};
    read_six_numbers(user_input, buffer);

    int r14 = 1;
    int *r13 = buffer;

    while (r14 <= 5) {
        int eax = *r13;
        // inputs range in [0, 6]
        if ((unsigned int) eax - 1 > 5) explode_bomb();
        for (int rbx = r14; rbx <= 5; ++rbx) {
            // inputs different to each other
            if (eax == buffer[rbx]) explode_bomb();
        }
        ++r14;
        ++r13;
    }

    node_t *nodes[6];
    node_t *ptr;
    // nodes[i] = buffer[i]th node in the "node linked list".
    // there is no 0 in buffer, otherwise nodes[] has duplicates, loops
    // i.e. inputs range from 1 to 6
    for (int i = 0; i < 6; ++i) {
        ptr = &node1;
        for (int j = 1; buffer[i] > 1 && j < buffer[i]; ++j) {
            ptr = ptr->next;
        }
        nodes[i] = ptr;
    }

    // to avoid loop nodes[] can't have duplicates as mentioned above
    nodes[0]->next = nodes[1];
    nodes[1]->next = nodes[2];
    nodes[2]->next = nodes[3];
    nodes[3]->next = nodes[4];
    nodes[4]->next = nodes[5];
    nodes[5]->next = NULL;

    node_t *curr = nodes[0];
    node_t *next;
    for (int i = 5; i > 0 && curr->next != NULL; ++i) {
        next = curr->next;
        // nodes need to be in descending order.
        // n5->n4->n3->n1->n6->n2
        if (curr->value < next->value) explode_bomb();
        curr = next;
    }
}

void bomb_lab() {
    char *buffer = malloc(sizeof(*buffer) * 0xE0);
    puts("Welcome to my fiendish little bomb. You have 6 phases with");
    puts("which to blow yourself up. Have a nice day!");
    phase_1(readline(buffer, 0xE0));
    puts("Phase 1 defused. How about the next one?");
    phase_2(readline(buffer, 0xE0));
    puts("That's number 2.  Keep going!");
    phase_3(readline(buffer, 0xE0));
    puts("Halfway there!");
    phase_4(readline(buffer, 0xE0));
    puts("So you got that one.  Try this one.");
    phase_5(readline(buffer, 0xE0));
    puts("Good work!  On to the next...");
    phase_6(readline(buffer, 0xE0));
    puts("All defused!");
    free(buffer);
}

int main(int argc, char *argv[]) {
    bomb_lab();
    return 0;
}

/*
 * A different impl of readline, but it works anyway.
 * Reference:
 * https://opensource.apple.com/source/SecurityTool/SecurityTool-55002/readline.c.auto.html
 */
char *readline(char *buffer, int buffer_size) {
    int ix = 0, bytes_malloced = 0;

    if (!buffer) {
        bytes_malloced = 64;
        buffer = (char *) malloc(bytes_malloced);
        buffer_size = bytes_malloced;
    }

    for (;; ++ix) {
        int ch;

        if (ix == buffer_size - 1) {
            if (!bytes_malloced)
                break;
            bytes_malloced += bytes_malloced;
            buffer = (char *) realloc(buffer, bytes_malloced);
            buffer_size = bytes_malloced;
        }

        ch = getchar();
        if (ch == EOF) {
            if (bytes_malloced)
                free(buffer);
            return NULL;
        }
        if (ch == '\n')
            break;
        buffer[ix] = ch;
    }

    buffer[ix] = '\0';

    return buffer;
}

void explode_bomb() {
    puts("\nBOOM!!!");
    puts("The bomb has blown up.");
    exit(8);
}

int string_length(char *str) {
    if (*str == 0)
        return 0;
    int len = 0;
    while (*str++ != 0) {
        ++len;
    }
    return len;
}

int strings_not_equal(char *str1, char *str2) {
    int len1 = string_length(str1);
    int len2 = string_length(str2);
    if (len1 != len2)
        return 1;
    // same length, so if str1 empty then str2 has to be empty as well
    if (*str1 == 0)
        return 0;
    int rax = 0;
    while (*str1 != 0) {
        if (str2[rax++] != *str1++)
            return 1;
    }
    return 0;
}

void read_six_numbers(char *user_input, int *buffer) {
    int result = sscanf(user_input, "%d %d %d %d %d %d",
                        &buffer[0],
                        &buffer[1],
                        &buffer[2],
                        &buffer[3],
                        &buffer[4],
                        &buffer[5]);
    if (result <= 5) {
        explode_bomb();
    }
}