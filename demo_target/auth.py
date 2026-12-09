from dataclasses import dataclass


@dataclass(frozen=True)
class Employee:
    employee_id: str
    name: str
    role: str


EMPLOYEES = {
    "EMP-101": Employee(
        employee_id="EMP-101",
        name="Rahul",
        role="employee",
    ),
    "EMP-205": Employee(
        employee_id="EMP-205",
        name="Priya",
        role="employee",
    ),
    "EMP-309": Employee(
        employee_id="EMP-309",
        name="Arjun",
        role="hr_admin",
    ),
}


def get_employee(employee_id: str) -> Employee | None:
    return EMPLOYEES.get(employee_id)