from launch import LaunchDescription
from launch.actions import SetEnvironmentVariable
from launch_ros.actions import Node


def generate_launch_description():
    return LaunchDescription([
        SetEnvironmentVariable('ROS_SECURITY_KEYSTORE', 'keystore'),
        SetEnvironmentVariable('ROS_SECURITY_ENABLE', 'false'),
        SetEnvironmentVariable('ROS_SECURITY_STRATEGY', 'Enforce'),
        Node(package='demo_nodes_cpp', executable='talker', ros_arguments=['--enclave', '/talker_listener/talker']),
        Node(package='demo_nodes_cpp', executable='listener', ros_arguments=['--enclave', '/talker_listener/listener']),
    ])
