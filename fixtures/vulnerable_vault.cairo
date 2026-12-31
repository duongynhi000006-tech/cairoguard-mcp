// CairoGuard-MCP Benchmark Fixture A: Intentionally Vulnerable Starknet Vault & AA Module
// Exercises all 16 Cairo 2.x / Starknet security rules (CG-01..CG-16) for deterministic testing.

#[starknet::contract]
mod VulnerableStarknetVault {
    use starknet::{
        ContractAddress, ClassHash, get_caller_address, get_block_timestamp,
        contract_address_const, syscalls::{replace_class_syscall, library_call_syscall, send_message_to_l1_syscall}
    };

    const SIGNER_SECRET: felt252 = 0xdeadbeefcafebabe1122334455667788;

    #[storage]
    struct Storage {
        owner: ContractAddress,
        l1_bridge: felt252,
        fee_bps: u128,
        balances: LegacyMap<ContractAddress, u256>,
        depositor_count: u32,
        token: ContractAddress,
    }

    #[external(v0)]
    fn upgrade(ref self: ContractState, new_class_hash: ClassHash) {
        replace_class_syscall(new_class_hash).unwrap();
    }

    #[l1_handler]
    fn handle_l1_deposit(ref self: ContractState, from_address: felt252, user: ContractAddress, amount: u256) {
        let cur = self.balances.read(user);
        self.balances.write(user, cur + amount);
    }

    fn __execute__(ref self: ContractState, calls: Array<felt252>) -> Array<Span<felt252>> {
        let mut out = ArrayTrait::new();
        out
    }

    fn withdraw_vault(ref self: ContractState, amount: u256) {
        let caller = get_caller_address();
        let bal = self.balances.read(caller);
        assert(bal >= amount, 'INSUFFICIENT');
        IERC20Dispatcher { contract_address: self.token.read() }.transfer(caller, amount);
        self.balances.write(caller, bal - amount);
    }

    fn run_plugin(ref self: ContractState, target_class: ClassHash, selector: felt252, calldata: Span<felt252>) {
        library_call_syscall(target_class, selector, calldata).unwrap();
    }

    fn set_owner(ref self: ContractState, new_owner: ContractAddress) {
        self.owner.write(new_owner);
    }

    fn narrow_amount(self: @ContractState, raw: felt252) -> u64 {
        let narrowed: u64 = raw.try_into().unwrap();
        narrowed
    }

    fn pick_raffle_winner(self: @ContractState, entrants: u64) -> u64 {
        let ts = get_block_timestamp();
        let winner = ts % entrants;
        winner
    }

    fn distribute_all_rewards(ref self: ContractState) {
        let total = self.depositor_count.read();
        let mut i: u32 = 0;
        while i < total {
            i += 1;
        }
    }

    fn compute_fee_share(self: @ContractState, amount: u128, fee: u128) -> u128 {
        let scaled = (amount / 10000) * fee;
        scaled
    }

    fn bridge_to_l1(ref self: ContractState, to_address: felt252, payload: Span<felt252>) {
        send_message_to_l1_syscall(to_address, payload).unwrap();
    }
}
