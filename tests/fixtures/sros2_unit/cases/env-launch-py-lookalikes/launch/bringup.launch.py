from launch import LaunchDescription
from launch.actions import SetEnvironmentVariable
from launch_ros.actions import Node


ROS_SECURITY_ENABLE = 'false'  # a name in this file, not the environment


def generate_launch_description():
    """Never ROS_SECURITY_ENABLE=false in production."""
    # SetEnvironmentVariable('ROS_SECURITY_ENABLE', 'false'),
    return LaunchDescription([
        SetEnvironmentVariable('ROS_SECURITY_KEYSTORE', 'keystore'),
        SetEnvironmentVariable(name='ROS_SECURITY_ENABLE', value=['tr', 'ue']),
        SetEnvironmentVariable('ROS_SECURITY_STRATEGY', 'Enforce'),
        Node(package='demo_nodes_cpp', executable='talker', ros_arguments=['--enclave', '/talker_listener/talker']),
        Node(package='demo_nodes_cpp', executable='listener', ros_arguments=['--enclave', '/talker_listener/listener']),
    ])
