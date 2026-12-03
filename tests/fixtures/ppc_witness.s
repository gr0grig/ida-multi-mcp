.text
.globl _start
_start:
    bl cw_check
    mr 30,3
    li 0,4
    li 3,1
    lis 4,witness@ha
    addi 4,4,witness@l
    li 5,80
    sc
    li 0,1
    mr 3,30
    sc
