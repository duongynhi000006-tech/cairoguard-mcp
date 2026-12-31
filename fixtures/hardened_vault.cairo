// CairoGuard-MCP Benchmark Fixture B: Hardened Starknet Vault & AA Reference Contract
// Demonstrates clean Cairo 2.x patterns yielding 0/16 false positives (security_score = 100).
// Note: Comment mentions replace_class_syscall, try_into().unwrap(), #[external(v0)], PRIVATE_KEY = 0x1111222233334444 to prove comment-stripping immunity.

#[starknet::contract]
mod HardenedStarknetVault {
    use starknet::{
        ContractAddress, ClassHash, get_caller_address,
        syscalls::{replace_class_syscall, library_call_syscall, send_message_to_l1_syscall}
    };

    #[storage]
    struct Storage {
        owner: ContractAddress,
        l1_bridge: felt252,
        approved_class: ClassHash,
        balances: LegacyMap<ContractAddress, u256>,
        depositor_count: u32,
        token: ContractAddress,
    }

    #[abi(embed_v0)]
    impl HardenedVaultImpl of IHardenedVault<ContractState> {
        fn upgrade(ref self: ContractState, new_class_hash: ClassHash) {
            self.ownable.assert_only_owner();
            replace_class_syscall(new_class_hash).unwrap();
            self.emit(Upgraded { class_hash: new_class_hash });
        }

        fn set_owner(ref self: ContractState, new_owner: ContractAddress) {
            self.ownable.assert_only_owner();
            assert(new_owner.is_non_zero(), 'ZERO_OWNER');
            self.owner.write(new_owner);
            self.emit(OwnerUpdated { owner: new_owner });
        }

        fn withdraw_vault(ref self: ContractState, amount: u256) {
            let caller = get_caller_address();
            let bal = self.balances.read(caller);
            assert(bal >= amount, 'INSUFFICIENT');
            self.balances.write(caller, bal - amount);
            let ok = IERC20Dispatcher { contract_address: self.token.read() }.transfer(caller, amount);
            assert(ok, 'ERC20_TRANSFER_FAILED');
        }

        fn run_approved_plugin(ref self: ContractState, selector: felt252, calldata: Span<felt252>) {
            self.ownable.assert_only_owner();
            let allowed_class = self.approved_class.read();
            library_call_syscall(allowed_class, selector, calldata).unwrap();
        }

        fn distribute_bounded(ref self: ContractState, max_items: u32) {
            let total = self.depositor_count.read();
            let limit = if total < max_items { total } else { max_items };
            let mut i: u32 = 0;
            while i < limit {
                i += 1;
            }
        }

        fn compute_fee_share(self: @ContractState, amount: u128, fee: u128) -> u128 {
            let scaled = (amount * fee) / 10000;
            scaled
        }

        fn bridge_to_l1(ref self: ContractState, payload: Span<felt252>) {
            let trusted_l1 = self.l1_bridge.read();
            assert(trusted_l1 != 0, 'UNSET_L1_BRIDGE');
            send_message_to_l1_syscall(trusted_l1, payload).unwrap();
        }
    }

    #[l1_handler]
    fn handle_l1_deposit(ref self: ContractState, from_address: felt252, user: ContractAddress, amount: u256) {
        assert(from_address == self.l1_bridge.read(), 'INVALID_L1_SENDER');
        assert(user.is_non_zero(), 'ZERO_USER');
        let cur = self.balances.read(user);
        self.balances.write(user, cur + amount);
    }

    fn __execute__(ref self: ContractState, calls: Array<felt252>) -> Array<Span<felt252>> {
        assert(get_caller_address().is_zero(), 'ONLY_PROTOCOL');
        let mut out = ArrayTrait::new();
        out
    }

    fn narrow_amount_safe(self: @ContractState, raw: felt252) -> u64 {
        match raw.try_into() {
            Option::Some(v) => v,
            Option::None => panic_with_felt252('OUT_OF_U64_RANGE'),
        }
    }
}
