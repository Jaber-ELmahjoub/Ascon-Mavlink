/* Minimal startup for STM32F407 (no interrupts are used by the benchmark). */
#include <stdint.h>
extern int main(void);
extern uint32_t _estack, _sdata, _edata, _sbss, _ebss, _sidata;

void Reset_Handler(void) {
    uint32_t *s = &_sidata, *d = &_sdata;
    while (d < &_edata) *d++ = *s++;          /* copy .data from flash */
    for (d = &_sbss; d < &_ebss; ) *d++ = 0;  /* zero .bss             */
    main();
    for (;;);
}

/* A fault stops here; OpenOCD will show the PC if something goes wrong. */
void Default_Handler(void) { __asm__ volatile ("bkpt #0"); for (;;); }

__attribute__((section(".isr_vector"), used))
void (*const vtable[16])(void) = {
    (void (*)(void)) &_estack, Reset_Handler,
    Default_Handler,            /* NMI          */
    Default_Handler,            /* HardFault    */
    Default_Handler,            /* MemManage    */
    Default_Handler,            /* BusFault     */
    Default_Handler,            /* UsageFault   */
    0, 0, 0, 0,
    Default_Handler,            /* SVCall       */
    Default_Handler,            /* DebugMonitor */
    0,
    Default_Handler,            /* PendSV       */
    Default_Handler             /* SysTick      */
};
