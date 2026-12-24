from agent.tools import doctor_tool, patient_tool

TOOLS = {doctor_tool.NAME: doctor_tool, patient_tool.NAME: patient_tool}

__all__ = ["TOOLS", "doctor_tool", "patient_tool"]
